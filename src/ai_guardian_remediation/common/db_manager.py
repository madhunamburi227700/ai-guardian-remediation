from datetime import datetime, timezone
import logging
from typing import Optional
from sqlalchemy.orm import Session

from ai_guardian_remediation.storage.db.v1.remediation import SQLRemediation, Status
from ai_guardian_remediation.storage.db.v1.vulnerabilities import SQLVulnerabilities
from ai_guardian_remediation.storage.db.v1.scans import SQLScans
from ai_guardian_remediation.storage.db.v1.projects import SQLProjects

logger = logging.getLogger(__name__)


class NoOpDatabaseManager:
    def bind_session(self, session_id: Optional[str]) -> None:
        pass

    def get_conversation(self) -> list[str]:
        return []

    async def save_remediation(self, remediation_id: str = None, *args, **kwargs) -> Optional[str]:
        return remediation_id

    async def save_vulnerability(self, *args, **kwargs) -> None:
        pass


class DatabaseManager:
    """Writes one request's remediation to the database.

    A service creates one DatabaseManager per request. ``start_generate``
    creates a new remediations row with a server-generated id; follow-ups and
    approvals find their row by the Claude Code ``session_id`` the UI sends
    back. The row is cached so every save in the request updates the same one.
    """

    def __init__(self, db_session: Session):
        self.remediation = SQLRemediation(db_session)
        self.vulnerability = SQLVulnerabilities(db_session)
        self.scan = SQLScans(db_session)
        self.project = SQLProjects(db_session)
        # remediations.id this request writes to, once created or found.
        self._row_id: Optional[str] = None
        # True once this request tried to create a row, so a failed create
        # never falls through to updating some other row.
        self._started = False
        # Claude Code session the request belongs to.
        self._session_id: Optional[str] = None

    def bind_session(self, session_id: Optional[str]) -> None:
        """Record the session a follow-up or approval request resumes."""
        self._session_id = session_id or None

    def get_conversation(self) -> list[str]:
        """The stream events stored so far for the bound session's remediation (empty when there are none)."""
        try:
            if self._row_id:
                row = self.remediation.get_remediation_by_id(self._row_id)
            elif self._session_id:
                row = self.remediation.get_remediation_by_session_id(self._session_id)
            else:
                return []
            return list((row or {}).get("conversation") or [])
        except Exception:
            logger.error("Failed to read the conversation: (details hidden for security)")
            return []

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

    def _find_row(
        self,
        remediation_id: Optional[str],
        vulnerability_id: str,
        team_id: Optional[str],
        session_id: Optional[str],
    ) -> Optional[str]:
        if self._row_id:
            return self._row_id
        if self._started:
            return None

        # Session ids are Claude Code UUIDs, unique per remediation run.
        if session_id:
            row = self.remediation.get_remediation_by_session_id(session_id)
            if row:
                return row["id"]

        # Rows created before session lookup used the client-supplied id.
        if remediation_id and self.remediation.get_remediation_by_id(remediation_id):
            return remediation_id

        # Older clients send neither: fall back to the team's most recent
        # remediation of this finding.
        if not session_id and not remediation_id:
            db_data = self.remediation.get_remediations_by_vulnerability_id(
                vulnerability_id, team_id=team_id
            )
            if db_data:
                return db_data[0]["id"]

        return None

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
        agent_name: str = None,
    ) -> Optional[str]:
        if extra_fields is None:
            extra_fields = {}

        if not vulnerability_id:
            logger.error("Vulnerability ID is not defined skipping DB op.")
            return remediation_id

        if status == Status.STARTED:
            # A new remediation attempt always gets its own row with a
            # server-generated id. The client id is not unique per run (CSPM
            # sends the cloud resource id), so it is never used as the key.
            self._started = True

            # remediations.vulnerability_id is a foreign key into
            # vulnerabilities.id (the surrogate primary key), so a new row
            # resolves the finding id to the vulnerabilities row saved just
            # before it.
            vulnerability_row_id = self.vulnerability.get_latest_id(vulnerability_id)
            if not vulnerability_row_id:
                logger.error(
                    f"No vulnerabilities row for {vulnerability_id}; skipping remediation DB op."
                )
                return None

            self._row_id = self.remediation.create_remediation(
                id=None,
                vulnerability_id=vulnerability_row_id,
                team_id=team_id,
                context_type=context_type,
                started_by=started_by,
                integrator_account_id=integrator_account_id,
                agent_name=agent_name,
            )
            return self._row_id

        new_session_id = extra_fields.get("session_id")
        row_id = self._find_row(
            remediation_id,
            vulnerability_id,
            team_id,
            self._session_id or new_session_id,
        )
        if new_session_id:
            self._session_id = new_session_id
        if not row_id:
            logger.error(
                f"No remediation found for session {self._session_id}, id {remediation_id} "
                f"or vulnerability {vulnerability_id}; skipping DB op."
            )
            return remediation_id

        self._row_id = row_id
        await self._update_remediation(row_id, status, extra_fields)
        return row_id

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
            logger.error("Vulnerability ID is not defined skipping vulnerabilities DB op.")
            return

        # Cloud (CSPM) findings have no project and arrive with project_id "".
        # Store NULL instead so scans.project_id doesn't reference a missing
        # projects row. Same for scan_id "", which would otherwise make
        # vulnerabilities.scan_id reference a scans row that was never created.
        project_id = project_id or None
        scan_id = scan_id or None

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
