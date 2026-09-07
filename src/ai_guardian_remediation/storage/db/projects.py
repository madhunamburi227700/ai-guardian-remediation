import logging
from typing import Optional

from sqlalchemy import Column, String
from sqlalchemy.orm import Session

from ai_guardian_remediation.storage.db.db import Base, ensure_table_schema


class Projects(Base):
    __tablename__ = "projects"

    project_id = Column(String, primary_key=True)
    project_name = Column(String)


class SQLProjects:
    def __init__(self, db_session: Session = None):
        self.session = db_session

    def create_project(
        self, project_id: str, project_name: Optional[str] = None
    ) -> Optional[str]:
        if not project_id:
            logging.error("Project ID is not defined, skipping projects DB op.")
            return None

        existing = self.session.query(Projects).get(project_id)
        if existing:
            # Backfill the name if it arrives on a later request.
            if project_name and not existing.project_name:
                existing.project_name = project_name
                try:
                    self.session.commit()
                except Exception as e:
                    self.session.rollback()
                    logging.error(f"Failed to update project {project_id}: {str(e)}")
            return project_id

        project = Projects(project_id=project_id, project_name=project_name)
        try:
            self.session.add(project)
            self.session.commit()
            return project_id
        except Exception as e:
            self.session.rollback()
            logging.error(f"Failed to save project: {str(e)}")
            return None


def ensure_projects_schema(engine) -> None:
    """Create the projects table and backfill any missing columns. Idempotent."""
    ensure_table_schema(engine, Projects.__table__)
