from typing import Optional, List

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.config import settings

from ai_guardian_remediation.core.agents.bir_remediation.factory import get_bir_agent

import logging
import uuid

from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.remediation import Status
from ai_guardian_remediation.audit import client as audit

logger = logging.getLogger(__name__)


class BIRRemediationService:
    def __init__(
        self,
        dockerfile: str,
        component: str,
        version: str,
        purl: str,
        category: str,
        in_dockerfile: bool,
        vulnerabilities: List[dict],
        vulnerability_id: str,
        docker_instruction: Optional[str] = None,
        line_number: Optional[int] = None,
        remediation_id: str = None,
        hub_id: str = None,
        user_email: Optional[str] = None,
    ):
        self.dockerfile = dockerfile
        self.vulnerability = {
            "component": component,
            "version": version,
            "purl": purl,
            "category": category,
            "in_dockerfile": str(in_dockerfile),
            "line_number": line_number,
            "docker_instruction": docker_instruction,
            "vulnerabilities": vulnerabilities
        }
        self.vulnerability_id = vulnerability_id
        self.remediation_id = remediation_id
        self.hub_id = hub_id

        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )

        self.agent = get_bir_agent(
            provider=settings.REMEDIATION_AGENT,
        )

    # # Audit events details section
    def _audit_details(self):
        return {
            "vulnerability_id": self.vulnerability_id,
            "agent": settings.REMEDIATION_AGENT,
            "agent_category": "BIR_agent",
        }

    async def generate_fix(
        self, session_id: str = None, message_type: str = None, user_message=None
    ):
        streamer = EventStreamer()
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())
        succeeded = False
        agent_failed = False
        failure_reason = None

        try:
            if message_type == "start_generate":

                # Audit event for Remediate Request
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=f"BIR remediation requested for component {self.vulnerability['component']} ({self.vulnerability['version']})",
                    track_id=track_id,
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )

                await self.db_manager.save_remediation(
                    self.remediation_id,
                    self.vulnerability_id,
                    self.hub_id,
                    Status.STARTED,
                    {"pr_link": "", "fix_branch": "", "conversation": None},
                )

                # Audit event for Remediation Started
                audit.emit_event(
                    event_name=audit.REMEDIATION_STARTED_EVENT,
                    status=audit.EVENT_STARTED,
                    message="BIR remediation processing started",
                    track_id=track_id,
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )

            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            async for data in self.agent.solutionize(
                session_id, self.dockerfile, self.vulnerability, message_type, user_message
            ):
                if data.get("type") == "system":
                    self.vulnerability_id = data["data"]["session_id"]
                if message_type == "start_generate":
                    await self.db_manager.save_remediation(
                        self.remediation_id,
                        self.vulnerability_id,
                        self.hub_id,
                        Status.STARTED,
                        {"pr_link": "", "fix_branch": "", "conversation": None, "agent": "BIR"},
                    )

                yield streamer.emit(raw_data=data)

                # Check if the agent reported an error in its output
                # Detect a Claude Code failure (token/usage limit, etc.) purely
                # for the audit trail. Nothing extra is shown in the UI here —
                if isinstance(data, dict) and data.get("type") == "result" and data.get("is_error"):
                    agent_failed = True
                    failure_reason = (
                        data.get("result")
                        or data.get("subtype")
                        or data.get("message")
                        or "Remediation agent reported an error"
                    )

            if agent_failed:
                # Audit only — no UI emit, no raise. Skip diff/save-as-generated
                # since the agent didn't actually finish successfully.
                logging.error(f"Agent reported failure: {failure_reason}")

                # Audit event for Remediation Failed
                audit.emit_event(
                    event_name=audit.REMEDIATION_FAILED_EVENT,
                    status=audit.EVENT_ERROR,
                    message=f"BIR remediation failed: {failure_reason}",
                    track_id=track_id,
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )
            else:
                succeeded = True

        except Exception as e:
            logging.error(f"Error in streaming: {str(e)}")
            yield streamer.emit("error", str(e))

            # Audit event for Remediation Failed
            audit.emit_event(
                event_name=audit.REMEDIATION_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"BIR remediation failed: {str(e)}",
                track_id=track_id,
                team_id=self.hub_id,
                details=self._audit_details(),
            )

        finally:
            logging.info("Sending completion marker")
            yield streamer.emit("done")

            # Audit event for Remediation Completed
            if succeeded and message_type == "start_generate":
                audit.emit_event(
                    event_name=audit.REMEDIATION_COMPLETED_EVENT,
                    status=audit.EVENT_SUCCESS,
                    message="BIR remediation processing completed",
                    track_id=track_id,
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                None,
                {"conversation": streamer.all(), "agent": "BIR"},
            )