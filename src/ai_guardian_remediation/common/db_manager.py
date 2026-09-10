from datetime import datetime, timezone
import logging
from typing import Optional
from sqlalchemy.orm import Session

from ai_guardian_remediation.storage.db.remediation import SQLRemediation, Status
from ai_guardian_remediation.storage.db.vulnerabilities import SQLVulnerabilities
from ai_guardian_remediation.storage.db.scans import SQLScans
from ai_guardian_remediation.storage.db.projects import SQLProjects


class NoOpDatabaseManager:
    async def save_remediation(self, remediation_id: str = None, *args, **kwargs) -> Optional[str]:
        return remediation_id

    async def save_vulnerability(self, *args, **kwargs) -> None:
        pass


class DatabaseManager:
    def __init__(self, db_session: Session):
        self.remediation = SQLRemediation(db_session)
        self.vulnerability = SQLVulnerabilities(db_session)
        self.scan = SQLScans(db_session)
        self.project = SQLProjects(db_session)

    async def _update_remediation(
        self,
        remediation_id: str,
        status: Status,
        extra_fields: dict,
    ):
        update_data = {**extra_fields}
        if status:
            update_data["status"] = status

        if status == Status.COMPLETED:
            update_data["completed_at"] = datetime.now(timezone.utc)

        self.remediation.update_remediation(
            remediation_id=remediation_id,
            update_data=update_data,
        )

    async def save_remediation(
        self,
        remediation_id: str,
        vulnerability_id: str,
        team_id: str,
        status: Status,
        extra_fields: dict = None,
        context_type: str = None,
        started_by: str = None,
        integrator_account_id: str = None,
    ) -> Optional[str]:
        if extra_fields is None:
            extra_fields = {}

        if not vulnerability_id:
            logging.error("Vulnerability ID is not defined skipping DB op.")
            return remediation_id

        # remediations.vulnerability_id is a foreign key into vulnerabilities.id
        # (the surrogate primary key), so a new remediation row resolves the
        # finding id to the vulnerabilities row saved just before it.
        if status == Status.STARTED:
            vulnerability_row_id = self.vulnerability.get_latest_id(vulnerability_id)
            if not vulnerability_row_id:
                logging.error(
                    f"No vulnerabilities row for {vulnerability_id}; skipping remediation DB op."
                )
                return remediation_id
            vulnerability_id = vulnerability_row_id

        # If remediation id is provided, proceed using the id
        if remediation_id:
            if status == Status.STARTED:
                self.remediation.create_remediation(
                    id=remediation_id,
                    vulnerability_id=vulnerability_id,
                    team_id=team_id,
                    context_type=context_type,
                    started_by=started_by,
                    integrator_account_id=integrator_account_id,
                )
            else:
                if not self.remediation.get_remediation_by_id(remediation_id):
                    logging.error(f"Remediation with id {remediation_id} not found skipping DB op.")
                    return remediation_id

                await self._update_remediation(remediation_id, status, extra_fields)
            return remediation_id
        else:
            if status == Status.STARTED:
                # A new remediation attempt always gets its own row, even if
                # this vulnerability already has prior remediation attempts.
                return self.remediation.create_remediation(
                    id=None,
                    vulnerability_id=vulnerability_id,
                    team_id=team_id,
                    context_type=context_type,
                    started_by=started_by,
                    integrator_account_id=integrator_account_id,
                )
            else:
                # Progress update for a remediation started without an explicit
                # id — fall back to the most recently created row for this
                # vulnerability.
                db_data = self.remediation.get_remediations_by_vulnerability_id(
                    vulnerability_id
                )
                if not len(db_data):
                    logging.error(
                        f"Remediation with vulnerability id {vulnerability_id} not found."
                    )
                    return None
                most_recent_id = db_data[0]["id"]
                await self._update_remediation(most_recent_id, status, extra_fields)
                return most_recent_id

    async def save_vulnerability(
        self,
        vulnerability_id: str,
        scan_id: Optional[str] = None,
        rule_name: Optional[str] = None,
        rule_message: Optional[str] = None,
        severity: Optional[str] = None,
        vulnerability_details: Optional[dict] = None,
        vulnerability_description: Optional[str] = None,
        scan_type: Optional[str] = None,
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ):
        if not vulnerability_id:
            logging.error("Vulnerability ID is not defined skipping vulnerabilities DB op.")
            return

        # Insert parents first so the vulnerabilities.scan_id ->
        # scans.scan_id -> projects.project_id foreign keys resolve.
        if project_id:
            self.project.create_project(project_id=project_id, project_name=project_name)
        if scan_id:
            self.scan.create_scan(scan_id=scan_id, project_id=project_id)

        return self.vulnerability.create_vulnerability(
            vulnerability_id=vulnerability_id,
            scan_id=scan_id,
            rule_name=rule_name,
            rule_message=rule_message,
            severity=severity,
            vulnerability_details=vulnerability_details,
            vulnerability_description=vulnerability_description,
            type=scan_type,
        )
