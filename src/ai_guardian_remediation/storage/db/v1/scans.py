import logging
import time
from typing import Optional

from sqlalchemy import Column, ForeignKey, String
from sqlalchemy.orm import Session

from ai_guardian_remediation.storage.db.db import Base, ensure_table_schema, log_db_call
from ai_guardian_remediation.storage.db.v1.projects import Projects  # noqa: F401  (FK target)

logger = logging.getLogger(__name__)


class Scans(Base):
    __tablename__ = "scans"

    scan_id = Column(String, primary_key=True)
    project_id = Column(String, ForeignKey("projects.project_id"))


class SQLScans:
    def __init__(self, db_session: Session = None):
        self.session = db_session

    def create_scan(
        self, scan_id: str, project_id: Optional[str] = None
    ) -> Optional[str]:
        if not scan_id:
            logger.error("Scan ID is not defined, skipping scans DB op.")
            return None

        existing = self.session.query(Scans).get(scan_id)
        if existing:
            # Backfill the project link if it arrives on a later request.
            if project_id and not existing.project_id:
                existing.project_id = project_id
                try:
                    self.session.commit()
                except Exception as e:
                    self.session.rollback()
                    logger.error(f"Failed to update scan {scan_id}: {str(e)}")
            return scan_id

        scan = Scans(scan_id=scan_id, project_id=project_id)
        started = time.monotonic()
        try:
            self.session.add(scan)
            self.session.commit()
            log_db_call("create_scan", started)
            return scan_id
        except Exception as e:
            self.session.rollback()
            log_db_call("create_scan", started, e)
            return None


def ensure_scans_schema(engine) -> None:
    """Create the scans table and backfill any missing columns. Idempotent."""
    ensure_table_schema(engine, Scans.__table__)
