from typing import Optional, List

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.config import settings

from ai_guardian_remediation.core.agents.bir_remediation.factory import (
    get_bir_agent,
    get_bir_without_dockerfile_agent,
)

import logging
import time
import uuid

from ai_guardian_remediation.common.image_registry.image_history import ImageReadError
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.v1.remediation import Status
from ai_guardian_remediation.audit import client as audit

logger = logging.getLogger(__name__)


class BIRRemediationService:
    def __init__(
        self,
        component: str,
        version: str,
        purl: str,
        vulnerabilities: List[dict],
        vulnerability_id: str,
        dockerfile: str = "",
        category: str = "",
        in_dockerfile: bool = False,
        docker_instruction: Optional[str] = None,
        line_number: Optional[int] = None,
        remediation_id: str = None,
        team_id: str = None,
        user_email: Optional[str] = None,
        scan_id: Optional[str] = None,
        scan_type: Optional[str] = None,
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
        severity: Optional[str] = None,
        vulnerability_description: Optional[str] = None,
        context_type: Optional[str] = None,
        started_by: Optional[str] = None,
        integrator_account_id: Optional[str] = None,
        artifact_tag: Optional[str] = None,
        artifact_sha: Optional[str] = None,
        artifact_name: Optional[str] = None,
        repository: Optional[str] = None,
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
            "vulnerabilities": vulnerabilities,
        }
        self.vulnerability_id = vulnerability_id
        self.remediation_id = remediation_id
        self.team_id = team_id
        self.scan_id = scan_id
        self.scan_type = scan_type
        self.project_id = project_id
        self.project_name = project_name
        self.severity = severity
        self.vulnerability_description = vulnerability_description
        self.context_type = context_type
        self.started_by = started_by
        self.integrator_account_id = integrator_account_id
        # History-only metadata; not part of the vulnerability sent to the agent.
        self.artifact_tag = artifact_tag
        self.artifact_sha = artifact_sha
        self.artifact_name = artifact_name
        self.repository = repository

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

    def _solutionize(self, session_id, message_type, user_message):
        return self.agent.solutionize(
            session_id,
            self.dockerfile,
            self.vulnerability,
            message_type,
            user_message,
        )

    async def generate_fix(
        self, session_id: str = None, message_type: str = None, user_message=None
    ):
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())
        streamer = EventStreamer(track_id=track_id)
        succeeded = False
        agent_failed = False
        failure_reason = None
        total_tokens = 0
        claude_session_id = session_id
        self.db_manager.bind_session(session_id)
        started = time.monotonic()
        logger.info(
            "BIR remediation generate started",
            extra={
                "agent": "BIR", "message_type": message_type,
                "remediation_id": self.remediation_id,
                "vulnerability_id": self.vulnerability_id,
                "team_id": self.team_id,
            },
        )

        try:
            if message_type == "start_generate":
                # Audit event for Remediate Request
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=f"BIR remediation requested for component {self.vulnerability['component']} ({self.vulnerability['version']})",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

                vulnerability_details = {
                    "component": self.vulnerability["component"],
                    "version": self.vulnerability["version"],
                    "purl": self.vulnerability["purl"],
                    "category": self.vulnerability["category"],
                    "in_dockerfile": self.vulnerability["in_dockerfile"],
                    "line_number": self.vulnerability["line_number"],
                    "docker_instruction": self.vulnerability["docker_instruction"],
                    "vulnerabilities": self.vulnerability["vulnerabilities"],
                    "artifact_tag": self.artifact_tag,
                    "artifact_sha": self.artifact_sha,
                    "artifact_name": self.artifact_name,
                    "repository": self.repository,
                }
                await self.db_manager.save_vulnerability(
                    vulnerability_id=self.vulnerability_id,
                    scan_id=self.scan_id,
                    rule_name=self.vulnerability["purl"],
                    rule_message=self.vulnerability["component"],
                    severity=self.severity,
                    vulnerability_details=vulnerability_details,
                    vulnerability_description=self.vulnerability_description,
                    scan_type=self.scan_type,
                    project_id=self.project_id,
                    project_name=self.project_name,
                )

                self.remediation_id = await self.db_manager.save_remediation(
                    self.remediation_id,
                    self.vulnerability_id,
                    self.team_id,
                    Status.STARTED,
                    context_type=self.context_type,
                    started_by=self.started_by,
                    integrator_account_id=self.integrator_account_id,
                    agent_name="BIR",
                )

                # Audit event for Remediation Started
                audit.emit_event(
                    event_name=audit.REMEDIATION_STARTED_EVENT,
                    status=audit.EVENT_STARTED,
                    message="BIR remediation processing started",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            async for data, event in streamer.stream(
                self._solutionize(session_id, message_type, user_message)
            ):
                yield event

                if data is None:  # heartbeat, nothing to check
                    continue

                # Save the Claude Code session on the row as soon as it starts, so
                # follow-ups and approvals can find this remediation by session.
                if isinstance(data, dict) and data.get("type") == "system":
                    new_session_id = (data.get("data") or {}).get("session_id")
                    if new_session_id and new_session_id != claude_session_id:
                        claude_session_id = new_session_id
                        await self.db_manager.save_remediation(
                            self.remediation_id,
                            self.vulnerability_id,
                            self.team_id,
                            None,
                            {"session_id": claude_session_id},
                        )

                # Check if the agent reported an error in its output
                # Detect a Claude Code failure (token/usage limit, etc.) purely
                # for the audit trail. Nothing extra is shown in the UI here —
                if isinstance(data, dict) and data.get("type") == "result":
                    total_tokens = data.get("total_tokens", 0) or 0
                    claude_session_id = data.get("session_id") or claude_session_id
                    if data.get("is_error"):
                        agent_failed = True
                        failure_reason = (
                            data.get("result")
                            or data.get("subtype")
                            or data.get("message")
                            or "Remediation agent reported an error"
                        )

            if agent_failed:
                # Tell the UI why, then skip diff/save-as-generated since the agent
                # didn't actually finish successfully.
                yield streamer.emit("error", failure_reason)
                logger.error(
                    f"Agent reported failure: {failure_reason}",
                    extra={
                        "agent": "BIR", "outcome": "failure",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                )

                # Audit event for Remediation Failed
                audit.emit_event(
                    event_name=audit.REMEDIATION_FAILED_EVENT,
                    status=audit.EVENT_ERROR,
                    message=f"BIR remediation failed: {failure_reason}",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )
                await self.db_manager.save_remediation(
                    self.remediation_id,
                    self.vulnerability_id,
                    self.team_id,
                    Status.FAILED,
                )
            else:
                succeeded = True
                logger.info(
                    "BIR remediation generate finished",
                    extra={
                        "agent": "BIR", "outcome": "success",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                )

        except Exception as e:
            failure = {
                "agent": "BIR", "outcome": "failure",
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
            if isinstance(e, ImageReadError):
                # Expected and fixable by the user (bad login, registry down): one line, no trace.
                logger.warning("BIR remediation generate failed: %s", e, extra=failure)
            else:
                logger.exception("BIR remediation generate failed", extra=failure)
            yield streamer.emit("error", str(e))

            # Audit event for Remediation Failed
            audit.emit_event(
                event_name=audit.REMEDIATION_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"BIR remediation failed: {str(e)}",
                track_id=track_id,
                team_id=self.team_id,
                details=self._audit_details(),
            )
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                Status.FAILED,
            )

        finally:
            logger.info("Sending completion marker")
            yield streamer.emit("done")

            # Audit event for Remediation Completed
            if succeeded and message_type == "start_generate":
                audit.emit_event(
                    event_name=audit.REMEDIATION_COMPLETED_EVENT,
                    status=audit.EVENT_SUCCESS,
                    message="BIR remediation processing completed",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                None,
                {
                    "conversation": streamer.all(),
                    "agent_name": "BIR",
                    "tokens_used": total_tokens,
                    "session_id": claude_session_id,
                },
            )


class BIRWithoutDockerfileService(BIRRemediationService):
    """BIR remediation for an artifact scan that has no Dockerfile.

    The history, audit and streaming are the ones of BIRRemediationService. Only the agent differs:
    it reads the image from its registry instead of a Dockerfile. The registry credential goes to
    the agent only, never to the remediation history.
    """

    def __init__(
        self,
        registry_auth: Optional[dict],
        component: str,
        version: str,
        purl: str,
        vulnerabilities: List[dict],
        vulnerability_id: str,
        artifact_name: str,
        sbom_details: Optional[dict] = None,
        remediation_id: Optional[str] = None,
        team_id: Optional[str] = None,
        user_email: Optional[str] = None,
        scan_id: Optional[str] = None,
        scan_type: Optional[str] = None,
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
        severity: Optional[str] = None,
        context_type: Optional[str] = None,
        started_by: Optional[str] = None,
        artifact_tag: Optional[str] = None,
        artifact_sha: Optional[str] = None,
        repository: Optional[str] = None,
    ):
        super().__init__(
            component=component,
            version=version,
            purl=purl,
            vulnerabilities=vulnerabilities,
            vulnerability_id=vulnerability_id,
            remediation_id=remediation_id,
            team_id=team_id,
            user_email=user_email,
            scan_id=scan_id,
            scan_type=scan_type,
            project_id=project_id,
            project_name=project_name,
            severity=severity,
            context_type=context_type,
            started_by=started_by,
            artifact_tag=artifact_tag,
            artifact_sha=artifact_sha,
            artifact_name=artifact_name,
            repository=repository,
        )
        self.agent = get_bir_without_dockerfile_agent(
            provider=settings.REMEDIATION_AGENT,
            image={"name": artifact_name, "tag": artifact_tag, "sha": artifact_sha},
            registry_auth=registry_auth,
            sbom_details=sbom_details,
        )

    def _solutionize(self, session_id, message_type, user_message):
        # This agent has no Dockerfile argument.
        return self.agent.solutionize(
            session_id, self.vulnerability, message_type, user_message
        )
