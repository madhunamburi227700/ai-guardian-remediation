import logging
from typing import Optional

from sqlalchemy import Column, ForeignKey, String
from sqlalchemy.orm import Session

from ai_guardian_remediation.storage.db.db import Base
from ai_guardian_remediation.storage.db.projects import Projects  # noqa: F401  (FK target)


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
            logging.error("Scan ID is not defined, skipping scans DB op.")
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
                    logging.error(f"Failed to update scan {scan_id}: {str(e)}")
            return scan_id

        scan = Scans(scan_id=scan_id, project_id=project_id)
        try:
            self.session.add(scan)
            self.session.commit()
            return scan_id
        except Exception as e:
            self.session.rollback()
            logging.error(f"Failed to save scan: {str(e)}")
            return None


def ensure_scans_schema(engine) -> None:
    """Create the scans table if it does not exist. Idempotent."""
    try:
        Scans.__table__.create(bind=engine, checkfirst=True)
    except Exception as exc:
        logging.error("Failed to ensure scans schema: %s", exc)
