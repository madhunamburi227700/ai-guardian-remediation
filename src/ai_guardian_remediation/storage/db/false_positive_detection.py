"""SQLAlchemy model + data-access for the ``fp_detection`` table.

Stores scan findings and their LLM-determined false-positive verdicts — one row
per finding. SAST for V1; extensible to SCA later via ``scan_type`` (+ future
columns). The three verdict columns (``false_positive``, ``fp_reasoning``,
``fp_confidence``) are NULL on intake and filled by the agent after analysis.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, insert as pg_insert
from sqlalchemy.orm import Session
from sqlalchemy.sql import func

from ai_guardian_remediation.storage.db.db import Base

logger = logging.getLogger(__name__)


class FalsePositiveDetection(Base):
    __tablename__ = "fp_detection"

    finding_id = Column(String, primary_key=True)
    track_id = Column(
        String, ForeignKey("fp_analysis.track_id"), nullable=False, index=True
    )
    scan_type = Column(String, nullable=False, server_default="sast")
    rule_name = Column(String, nullable=False)
    rule_message = Column(Text, nullable=False)
    file_path = Column(Text, nullable=False)
    line = Column(Integer, nullable=False)
    cwe = Column(JSONB, nullable=True)
    false_positive = Column(Boolean, nullable=True)
    fp_reasoning = Column(Text, nullable=True)
    fp_confidence = Column(String, nullable=True)
    # NOTE: the DB column is "metadata", but that attribute name is reserved by
    # SQLAlchemy's declarative Base, so the Python attribute is "finding_metadata".
    finding_metadata = Column("metadata", JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class SQLFalsePositiveDetection:
    """Data-access helper for the fp_detection table."""

    def __init__(self, db_session: Session) -> None:
        self.session = db_session

    def insert_findings(
        self, track_id: str, findings: list[dict[str, Any]], scan_type: str = "sast"
    ) -> int:
        """Bulk-insert findings for a run (idempotent on finding_id).

        Each ``finding`` dict is expected to carry: finding_id, rule_name,
        rule_message, file_path, line, and optionally cwe + a metadata blob.
        Returns the number of rows submitted.
        """
        if not findings:
            return 0
        rows = []
        for f in findings:
            location = f.get("location") or {}
            rows.append(
                {
                    "finding_id": f["finding_id"],
                    "track_id": track_id,
                    "scan_type": scan_type,
                    "rule_name": f.get("rule_name"),
                    "rule_message": f.get("rule_message"),
                    "file_path": f.get("file_path") or location.get("file_path"),
                    "line": f.get("line") or location.get("line"),
                    "cwe": f.get("cwe"),
                    "finding_metadata": f.get("metadata"),
                }
            )
        try:
            stmt = pg_insert(FalsePositiveDetection).values(rows)
            stmt = stmt.on_conflict_do_nothing(index_elements=["finding_id"])
            result = self.session.execute(stmt)
            self.session.commit()
            # rowcount reflects rows actually inserted (conflicts skipped are excluded)
            return result.rowcount if result.rowcount is not None else 0
        except Exception as exc:
            self.session.rollback()
            logger.error("Failed to insert findings for track %s: %s", track_id, exc)
            # Raise instead of returning a 0 sentinel the caller ignores, so a real
            # DB failure marks the run failed rather than proceeding to classify
            # findings that were never persisted.
            raise

    def update_verdict(
        self,
        finding_id: str,
        false_positive: Optional[bool],
        fp_reasoning: Optional[str] = None,
        fp_confidence: Optional[str] = None,
    ) -> Optional[FalsePositiveDetection]:
        """Write the agent's verdict back to a single finding."""
        try:
            row = self.session.query(FalsePositiveDetection).get(finding_id)
            if not row:
                return None
            row.false_positive = false_positive
            row.fp_reasoning = fp_reasoning
            row.fp_confidence = fp_confidence
            self.session.commit()
            return row
        except Exception as exc:
            self.session.rollback()
            logger.error("Failed to update verdict for finding %s: %s", finding_id, exc)
            return None

    def get_by_track(self, track_id: str) -> list[dict[str, Any]]:
        """Return all findings (with verdicts) for a run."""
        try:
            rows = (
                self.session.query(FalsePositiveDetection)
                .filter_by(track_id=track_id)
                .all()
            )
            return [
                {
                    "finding_id": r.finding_id,
                    "track_id": r.track_id,
                    "scan_type": r.scan_type,
                    "rule_name": r.rule_name,
                    "rule_message": r.rule_message,
                    "file_path": r.file_path,
                    "line": r.line,
                    "cwe": r.cwe,
                    "false_positive": r.false_positive,
                    "fp_reasoning": r.fp_reasoning,
                    "fp_confidence": r.fp_confidence,
                    "metadata": r.finding_metadata,
                    "created_at": r.created_at,
                    "updated_at": r.updated_at,
                }
                for r in rows
            ]
        except Exception as exc:
            logger.error("Failed to fetch findings for track %s: %s", track_id, exc)
            return []


def ensure_fp_detection_schema(engine) -> None:
    """Create the fp_detection table if it does not exist.

    Idempotent — no-op when the table is already present.
    """
    try:
        FalsePositiveDetection.__table__.create(bind=engine, checkfirst=True)
    except Exception as exc:
        logger.error("Failed to ensure fp_detection schema: %s", exc)
