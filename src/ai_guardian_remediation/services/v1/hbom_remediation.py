import logging
import time
import uuid
from typing import Any, Optional, List

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.config import settings
from ai_guardian_remediation.core.agents.hbom_remediation.factory import get_hbom_agent
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.v1.remediation import Status
from ai_guardian_remediation.audit import client as audit

logger = logging.getLogger(__name__)


class HBOMRemediationService:
    """Advisory HBOM remediation.

    Unlike the CVE/SCA/CBOM services there is no repository: the agent only
    web-researches the vulnerability-free firmware/device version(s) for the
    asset's CVEs and streams the recommendation back. There is therefore no
    clone, no diff, and no apply/PR phase — the service is generate-only.

    The whole device is one remediation unit: all the firmware CVEs on the asset
    are researched together, because the agent's job is to find the single
    firmware version that clears all of them.
    """

    def __init__(
        self,
        asset_name: str,
        device_description: str,
        manufacturer: str,
        component: str,
        component_version: str,
        serial_number: str,
        vulnerabilities: List[dict],
        vulnerability_id: str,
        asset_information: Optional[dict] = None,
        component_tree: Optional[Any] = None,
        remediation_id: str = None,
        team_id: str = None,
        scan_id: Optional[str] = None,
        scan_type: Optional[str] = None,
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
        severity: Optional[str] = None,
        vulnerability_description: Optional[str] = None,
        context_type: Optional[str] = None,
        started_by: Optional[str] = None,
        integrator_account_id: Optional[str] = None,
        config_id: Optional[str] = None,
        config_name: Optional[str] = None,
    ):
        self.asset_name = asset_name
        self.device_description = device_description
        self.manufacturer = manufacturer
        self.component = component
        self.component_version = component_version
        self.serial_number = serial_number
        self.asset_information = asset_information or {}
        self.component_tree = component_tree
        self.vulnerabilities = vulnerabilities or []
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
        self.config_id = config_id
        self.config_name = config_name
        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )

        self.agent = get_hbom_agent(
            provider=settings.REMEDIATION_AGENT,
            asset_name=asset_name,
            device_description=device_description,
            manufacturer=manufacturer,
            component=component,
            component_version=component_version,
            serial_number=serial_number,
            asset_information=self.asset_information,
            component_tree=self.component_tree,
            vulnerabilities=self.vulnerabilities,
        )

    # Audit events details section
    def _audit_details(self):
        return {
            "vulnerability_id": self.vulnerability_id,
            "agent": settings.REMEDIATION_AGENT,
            "agent_category": "HBOM_agent",
        }

    async def generate_fix(
        self, session_id: str = None, message_type: str = None, user_message=None
    ):
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())
        streamer = EventStreamer(track_id=track_id)
        agent_failed = False
        failure_reason = None
        total_tokens = 0
        claude_session_id = session_id
        self.db_manager.bind_session(session_id)
        started = time.monotonic()
        logger.info(
            "HBOM remediation generate started",
            extra={
                "agent": "HBOM", "message_type": message_type,
                "remediation_id": self.remediation_id,
                "vulnerability_id": self.vulnerability_id,
                "team_id": self.team_id,
            },
        )

        try:
            if message_type == "start_generate":
                # Audit event for remediation requested
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=(
                        f"HBOM remediation requested for {self.asset_name} "
                        f"({self.component} {self.component_version}) "
                        f"with {len(self.vulnerabilities)} firmware CVE(s)"
                    ),
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

                vulnerability_details = {
                    "asset_name": self.asset_name,
                    "device_description": self.device_description,
                    "manufacturer": self.manufacturer,
                    "component": self.component,
                    "component_version": self.component_version,
                    "serial_number": self.serial_number,
                    "asset_information": self.asset_information,
                    "component_tree": self.component_tree,
                    "vulnerabilities": self.vulnerabilities,
                    # HBOM scan config, surfaced in remediation history for UI navigation.
                    "config_id": self.config_id,
                    "config_name": self.config_name,
                }
                await self.db_manager.save_vulnerability(
                    vulnerability_id=self.vulnerability_id,
                    scan_id=self.scan_id,
                    rule_name=self.asset_name,
                    rule_message=self.vulnerability_description,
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
                    agent_name="HBOM",
                )

                # Audit event for remediation started
                audit.emit_event(
                    event_name=audit.REMEDIATION_STARTED_EVENT,
                    status=audit.EVENT_STARTED,
                    message="Remediation processing started",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            # Wrap the agent generator so a progress heartbeat is emitted when it
            # goes silent (long WebSearch/WebFetch research turns), keeping the SSE
            # connection alive past idle timeouts.
            async for data, event in streamer.stream(
                self.agent.generate_fix(session_id, message_type, user_message)
            ):
                yield event

                if data is None:  # heartbeat, nothing to inspect
                    continue

                # Save the Claude Code session on the row as soon as it starts, so
                # follow-ups can find this remediation by session.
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

                # Detect a Claude Code failure (token/usage limit, etc.) purely
                # for the audit trail.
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
                logger.error(
                    f"Agent reported failure: {failure_reason}",
                    extra={
                        "agent": "HBOM", "outcome": "failure",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                )

                # Audit event for remediation failed
                audit.emit_event(
                    event_name=audit.REMEDIATION_FAILED_EVENT,
                    status=audit.EVENT_ERROR,
                    message=f"Remediation failed: {failure_reason}",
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
                # Advisory remediation: the recommendation the agent streamed IS
                # the generated fix. There is no diff/PR, so success lands on
                # FIX_GENERATED directly.
                await self.db_manager.save_remediation(
                    self.remediation_id,
                    self.vulnerability_id,
                    self.team_id,
                    Status.FIX_GENERATED,
                )

                # Audit event for remediation completed
                audit.emit_event(
                    event_name=audit.REMEDIATION_COMPLETED_EVENT,
                    status=audit.EVENT_SUCCESS,
                    message="Remediation processing completed",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )
                logger.info(
                    "HBOM remediation generate finished",
                    extra={
                        "agent": "HBOM", "outcome": "success",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                )

        except Exception as e:
            logger.exception(
                "HBOM remediation generate failed",
                extra={
                    "agent": "HBOM", "outcome": "failure",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                },
            )
            yield streamer.emit("error", str(e))

            # Audit event for remediation failed
            audit.emit_event(
                event_name=audit.REMEDIATION_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"Remediation failed: {str(e)}",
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
            yield streamer.emit("done")
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                None,
                {
                    "conversation": streamer.all(),
                    "agent_name": "HBOM",
                    "tokens_used": total_tokens,
                    "session_id": claude_session_id,
                },
            )
