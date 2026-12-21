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
from ai_guardian_remediation.storage.db.v1.run_status import RunStatus

logger = logging.getLogger(__name__)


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
        fixedVersion, title, severity, cwe/cweList, and a metadata blob. Verdict
        fields (false_positive, fp_reason, fp_reasoning, fp_confidence,
        exploitation_evidence, app_source) are optional too — present for rows
        carried over from a prior run (reuse), absent (NULL) for rows about to be
        analyzed — so a reused run's rows can be written in this one statement
        instead of an insert followed by a per-row update.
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
                    "false_positive": d.get("false_positive"),
                    "fp_reason": d.get("fp_reason"),
                    "fp_reasoning": d.get("fp_reasoning"),
                    "fp_confidence": d.get("fp_confidence"),
                    "exploitation_evidence": d.get("exploitation_evidence"),
                    "app_source": d.get("app_source"),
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
            logger.error("Failed to insert SCA detections for track %s: %s", track_id, exc)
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
            logger.error("Failed to update SCA verdict for %s: %s", detection_id, exc)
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
            logger.error("Failed to fetch SCA detections for track %s: %s", track_id, exc)
            return []

    def get_verdicts_by_file(
        self,
        findings_file_path: str,
        commit_sha: str,
        exclude_track_id: Optional[str] = None,
    ) -> dict[tuple, dict[str, Any]]:
        """Prior non-NULL verdicts from FINISHED runs of one file AT ONE COMMIT.

        A verdict is only valid for the exact code it was made on — e.g. a CVE
        judged a false positive because the vulnerable function is never called
        stops being one the moment someone adds the call. SSD re-sends the same
        ``findings_file_path`` across commits, so reuse MUST also match
        ``commit_sha``; otherwise a verdict from commit A would be reused for
        commits B, C, D and a now-real vulnerability would stay hidden.

        Only terminal (completed/failed) runs are read — an in-progress run is still
        writing its rows, so reusing from it would pick up a half-finished run.
        Postgres ``DISTINCT ON`` returns the newest row per (component, cve) in a
        single query (no per-run scan in Python), and the empty-reasoning guard
        runs in SQL so the SQL result is exactly what we reuse. Returns
        ``{(component, cve): verdict}``; empty on any error so the caller just
        analyzes everything.
        """
        try:
            from ai_guardian_remediation.storage.db.v1.fp_analysis import FPAnalysis

            query = (
                self.session.query(FPScaDetection)
                .join(FPAnalysis, FPScaDetection.track_id == FPAnalysis.track_id)
                .filter(FPAnalysis.findings_file_path == findings_file_path)
                .filter(FPAnalysis.commit_sha == commit_sha)
                # Only settled runs — skip ones still in progress (their rows are
                # still being written). RunStatus.terminal() is the source of truth.
                .filter(FPAnalysis.status.in_(RunStatus.terminal()))
                .filter(FPScaDetection.false_positive.isnot(None))
                # Drop empty/whitespace reasoning in SQL (NULL trims to NULL, which
                # is not > 0) so the newest-per-key row is also a usable verdict.
                .filter(func.length(func.trim(FPScaDetection.fp_reasoning)) > 0)
                .distinct(FPScaDetection.component, FPScaDetection.cve)
                .order_by(
                    FPScaDetection.component,
                    FPScaDetection.cve,
                    FPScaDetection.updated_at.desc(),
                )
            )
            if exclude_track_id is not None:
                query = query.filter(FPScaDetection.track_id != exclude_track_id)

            out: dict[tuple, dict[str, Any]] = {}
            for r in query.all():
                out[(r.component, r.cve)] = {
                    "cve": r.cve,
                    "detection_id": r.detection_id,
                    "false_positive": r.false_positive,
                    "fp_reason": r.fp_reason,
                    "fp_reasoning": r.fp_reasoning,
                    "fp_confidence": r.fp_confidence,
                    "exploitation_evidence": r.exploitation_evidence,
                    "app_source": r.app_source,
                }
            return out
        except Exception as exc:
            logger.error(
                "Failed to load prior SCA verdicts for file %s: %s",
                findings_file_path, exc,
            )
            # A failed statement aborts the Postgres transaction; roll back so the
            # next statement on this session (insert_detections) is not poisoned
            # with "current transaction is aborted". A lookup failure must cost
            # only a full re-analysis, not the whole run.
            try:
                self.session.rollback()
            except Exception:
                logger.exception(
                    "Rollback after failed SCA verdict lookup also failed"
                )
            return {}


def ensure_fp_sca_detection_schema(engine) -> None:
    """Create the fp_sca_detection table if it does not exist. Idempotent."""
    try:
        FPScaDetection.__table__.create(bind=engine, checkfirst=True)
    except Exception as exc:
        logger.error("Failed to ensure fp_sca_detection schema: %s", exc)
