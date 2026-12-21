"""SQLAlchemy model + data-access for the ``fp_analysis`` table.

One row per false-positive run, keyed by ``track_id`` (the unique tracking id
from the trigger payload). Parent of ``fp_detection`` (whose ``track_id`` is a
foreign key into this table). Stores the run's inputs and
status so the GET status endpoint can report progress per ``track_id``.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from sqlalchemy import Column, DateTime, Index, Integer, String, Text, text
from sqlalchemy.orm import Session
from sqlalchemy.sql import func

from ai_guardian_remediation.storage.db.db import Base

logger = logging.getLogger(__name__)


class FPAnalysis(Base):
    __tablename__ = "fp_analysis"

    track_id = Column(String, primary_key=True)
    repository_url = Column(String, nullable=True)
    branch = Column(String, nullable=True)
    commit_sha = Column(String, nullable=True)
    findings_file_path = Column(Text, nullable=True)
    scan_type = Column(String, nullable=False, server_default="sast")
    tool = Column(String, nullable=True)
    status = Column(String, nullable=False, server_default="pending")
    total_findings = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    # The SCA verdict-reuse lookup filters prior runs by (findings_file_path,
    # commit_sha); without this index it scans fp_analysis on every run.
    __table_args__ = (
        Index("ix_fp_analysis_file_commit", "findings_file_path", "commit_sha"),
    )


class SQLFPAnalysis:
    """Data-access helper for the fp_analysis table."""

    def __init__(self, db_session: Session) -> None:
        self.session = db_session

    def create(
        self,
        track_id: str,
        repository_url: Optional[str] = None,
        branch: Optional[str] = None,
        commit_sha: Optional[str] = None,
        findings_file_path: Optional[str] = None,
        scan_type: str = "sast",
        tool: Optional[str] = None,
        total_findings: Optional[int] = None,
        status: str = "pending",
    ) -> Optional[str]:
        """Create the run row (must exist before findings are inserted, per the FK)."""
        row = FPAnalysis(
            track_id=track_id,
            repository_url=repository_url,
            branch=branch,
            commit_sha=commit_sha,
            findings_file_path=findings_file_path,
            scan_type=scan_type,
            tool=tool,
            total_findings=total_findings,
            status=status,
        )
        try:
            self.session.add(row)
            self.session.commit()
            return track_id
        except Exception as exc:
            self.session.rollback()
            logger.error("Failed to create fp_analysis %s: %s", track_id, exc)
            return None

    def update_status(
        self, track_id: str, status: str, **fields: Any
    ) -> Optional[FPAnalysis]:
        """Update status (and optional fields: total_findings, error_message,
        started_at, completed_at) for a run."""
        try:
            row = self.session.query(FPAnalysis).get(track_id)
            if not row:
                return None
            row.status = status
            for key, value in fields.items():
                if hasattr(row, key):
                    setattr(row, key, value)
            self.session.commit()
            return row
        except Exception as exc:
            self.session.rollback()
            logger.error("Failed to update fp_analysis %s: %s", track_id, exc)
            return None

    def get(self, track_id: str) -> Optional[dict[str, Any]]:
        """Fetch a run's status/metadata (for the GET status endpoint)."""
        try:
            r = self.session.query(FPAnalysis).get(track_id)
            if not r:
                return None
            return {
                "track_id": r.track_id,
                "repository_url": r.repository_url,
                "branch": r.branch,
                "commit_sha": r.commit_sha,
                "findings_file_path": r.findings_file_path,
                "scan_type": r.scan_type,
                "tool": r.tool,
                "status": r.status,
                "total_findings": r.total_findings,
                "error_message": r.error_message,
                "created_at": r.created_at,
                "started_at": r.started_at,
                "completed_at": r.completed_at,
                "updated_at": r.updated_at,
            }
        except Exception as exc:
            logger.error("Failed to fetch fp_analysis %s: %s", track_id, exc)
            return None


def ensure_fp_analysis_schema(engine) -> None:
    """Create the fp_analysis table if it does not exist. Idempotent."""
    try:
        FPAnalysis.__table__.create(bind=engine, checkfirst=True)
        # ``create`` only adds indexes when it creates the table; add the reuse
        # lookup index explicitly so existing tables get it too.
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_fp_analysis_file_commit "
                "ON fp_analysis (findings_file_path, commit_sha)"
            ))
    except Exception as exc:
        logger.error("Failed to ensure fp_analysis schema: %s", exc)
