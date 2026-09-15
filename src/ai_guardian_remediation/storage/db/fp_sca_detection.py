"""SQLAlchemy model + data-access for the ``fp_sca_detection`` table.

Stores SCA dependency findings and their LLM-determined false-positive verdicts
— one row per (component, CVE). Child of ``fp_analysis`` (shared run table, via
``track_id``). Mirrors the SAST ``fp_detection`` helper, but the columns are
package/CVE-centric (component/version/cve/advisory) rather than file:line.

The verdict columns (``false_positive``, ``fp_reason``, ``fp_reasoning``,
``fp_confidence``, ``exploitation_evidence``, ``app_source``) are NULL on intake
and filled by the agent after analysis.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, insert as pg_insert
from sqlalchemy.orm import Session
from sqlalchemy.sql import func

from ai_guardian_remediation.storage.db.db import Base


class FPScaDetection(Base):
    __tablename__ = "fp_sca_detection"

    detection_id = Column(String, primary_key=True)  # hash(track_id, component, cve)
    track_id = Column(
        String, ForeignKey("fp_analysis.track_id"), nullable=False, index=True
    )
    scan_type = Column(String, nullable=False, server_default="sca")
    component = Column(String, nullable=False)
    ecosystem = Column(String, nullable=True)          # maven/pypi/golang/npm
    installed_version = Column(String, nullable=True)
    fixed_version = Column(JSONB, nullable=True)        # list — fixes across branches
    cve = Column(String, nullable=False)               # CVE / GHSA id
    title = Column(Text, nullable=True)                # advisory (vulnerable-unit source)
    severity = Column(String, nullable=True)
    cwe = Column(JSONB, nullable=True)
    false_positive = Column(Boolean, nullable=True)    # NULL=unjudged, true=FP, false=TP
    fp_reason = Column(String, nullable=True)          # criterion a / b / c
    fp_reasoning = Column(Text, nullable=True)
    fp_confidence = Column(String, nullable=True)       # high/medium/low
    exploitation_evidence = Column(Text, nullable=True)
    app_source = Column(JSONB, nullable=True)          # file:line evidence cited
    # DB column is "metadata"; that attribute name is reserved by SQLAlchemy's Base.
    detection_metadata = Column("metadata", JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class SQLFPScaDetection:
    """Data-access helper for the fp_sca_detection table."""

    def __init__(self, db_session: Session) -> None:
        self.session = db_session

    def insert_detections(
        self, track_id: str, detections: list[dict[str, Any]], scan_type: str = "sca"
    ) -> int:
        """Bulk-insert detections for a run (idempotent on detection_id).

        Each ``detection`` dict carries: detection_id, component, cve, and
        optionally ecosystem, installed_version/installedVersion, fixed_version/
        fixedVersion, title, severity, cwe/cweList, and a metadata blob.
        Returns the number of rows actually inserted.
        """
        if not detections:
            return 0
        rows = []
        for d in detections:
            rows.append(
                {
                    "detection_id": d["detection_id"],
                    "track_id": track_id,
                    "scan_type": scan_type,
                    "component": d.get("component"),
                    "ecosystem": d.get("ecosystem"),
                    "installed_version": d.get("installed_version")
                    or d.get("installedVersion"),
                    "fixed_version": d.get("fixed_version") or d.get("fixedVersion"),
                    "cve": d.get("cve") or d.get("vulnerability"),
                    "title": d.get("title"),
                    "severity": d.get("severity"),
                    "cwe": d.get("cwe") or d.get("cweList"),
                    "detection_metadata": d.get("metadata"),
                }
            )
        try:
            stmt = pg_insert(FPScaDetection).values(rows)
            stmt = stmt.on_conflict_do_nothing(index_elements=["detection_id"])
            result = self.session.execute(stmt)
            self.session.commit()
            return result.rowcount if result.rowcount is not None else 0
        except Exception as exc:
            self.session.rollback()
            logging.error("Failed to insert SCA detections for track %s: %s", track_id, exc)
            # Raise so a real DB failure marks the run failed instead of proceeding
            # to classify detections that were never persisted.
            raise

    def update_verdict(
        self,
        detection_id: str,
        false_positive: Optional[bool],
        fp_reason: Optional[str] = None,
        fp_reasoning: Optional[str] = None,
        fp_confidence: Optional[str] = None,
        exploitation_evidence: Optional[str] = None,
        app_source: Optional[Any] = None,
    ) -> Optional[FPScaDetection]:
        """Write the agent's verdict back to a single detection."""
        try:
            row = self.session.query(FPScaDetection).get(detection_id)
            if not row:
                return None
            row.false_positive = false_positive
            row.fp_reason = fp_reason
            row.fp_reasoning = fp_reasoning
            row.fp_confidence = fp_confidence
            row.exploitation_evidence = exploitation_evidence
            row.app_source = app_source
            self.session.commit()
            return row
        except Exception as exc:
            self.session.rollback()
            logging.error("Failed to update SCA verdict for %s: %s", detection_id, exc)
            return None

    def get_by_track(self, track_id: str) -> list[dict[str, Any]]:
        """Return all detections (with verdicts) for a run."""
        try:
            rows = (
                self.session.query(FPScaDetection)
                .filter_by(track_id=track_id)
                .all()
            )
            return [
                {
                    "detection_id": r.detection_id,
                    "track_id": r.track_id,
                    "scan_type": r.scan_type,
                    "component": r.component,
                    "ecosystem": r.ecosystem,
                    "installed_version": r.installed_version,
                    "fixed_version": r.fixed_version,
                    "cve": r.cve,
                    "title": r.title,
                    "severity": r.severity,
                    "cwe": r.cwe,
                    "false_positive": r.false_positive,
                    "fp_reason": r.fp_reason,
                    "fp_reasoning": r.fp_reasoning,
                    "fp_confidence": r.fp_confidence,
                    "exploitation_evidence": r.exploitation_evidence,
                    "app_source": r.app_source,
                    "metadata": r.detection_metadata,
                    "created_at": r.created_at,
                    "updated_at": r.updated_at,
                }
                for r in rows
            ]
        except Exception as exc:
            logging.error("Failed to fetch SCA detections for track %s: %s", track_id, exc)
            return []


def ensure_fp_sca_detection_schema(engine) -> None:
    """Create the fp_sca_detection table if it does not exist. Idempotent."""
    try:
        FPScaDetection.__table__.create(bind=engine, checkfirst=True)
    except Exception as exc:
        logging.error("Failed to ensure fp_sca_detection schema: %s", exc)
