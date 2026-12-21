import asyncio
import json
import logging
import os
import uuid
from typing import Dict, Optional

from ai_guardian_remediation.common.cspm_mcp_client import (
    CspmMcpClient,
    CspmMcpClientError,
    GetCSPMResourceBlastRadiusParams,
    GetNetworkMapParams,
    NetworkMapResponse,
)
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.common.git_manager import GitRepoManager
from ai_guardian_remediation.common.utils import (
    get_clone_directory_name,
    resolve_repo_url,
)
from ai_guardian_remediation.config import settings
from ai_guardian_remediation.core.agents.cspm_remediation import (
    DEFAULT_CLONE_TMP_DIRECTORY,
    DEFAULT_REMEDIATION_SUB_DIR,
)
from ai_guardian_remediation.core.agents.cspm_remediation.factory import get_cspm_agent
from ai_guardian_remediation.audit import client as audit

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.v1.remediation import Status

logger = logging.getLogger(__name__)


class CSPMRemediationService:
    def __init__(
        self,
        platform: str,
        organization: str,
        repository: str,
        branch: str,
        rule: str,
        rule_message: str,
        file_path: str,
        line_no: int,
        git_token: str,
        vulnerability_id: str,
        artifact_sha: str,
        commit_sha: str,
        remediation_id: str = None,
        team_id: Optional[str] = None,
        user_email: Optional[str] = None,
        item_id: Optional[str] = None,
        cloud_provider: Optional[str] = None,
        cloud_name: Optional[str] = None,
        service_name: Optional[str] = None,
        affected_resource: Optional[str] = None,
        details: Optional[str] = None,
        context: Optional[str] = None,
        azure_organization: Optional[str] = None,
        scan_id: Optional[str] = None,
        scan_type: Optional[str] = None,
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
        severity: Optional[str] = None,
        vulnerability_description: Optional[str] = None,
        context_type: Optional[str] = None,
        started_by: Optional[str] = None,
        integrator_account_id: Optional[str] = None,
    ):
        self.rule = rule
        self.rule_message = rule_message
        self.line_no = line_no
        self.file_path = file_path
        self.remediation_id = remediation_id
        self.team_id = team_id
        self.vulnerability_id = vulnerability_id
        self.platform = platform
        self.organization = organization
        self.repository = repository
        self.scan_id = scan_id
        self.scan_type = scan_type
        self.project_id = project_id
        self.project_name = project_name
        self.severity = severity
        self.vulnerability_description = vulnerability_description
        self.context_type = context_type
        self.started_by = started_by
        self.integrator_account_id = integrator_account_id
        self.artifact_sha = artifact_sha or ""
        self.commit_sha = commit_sha or ""
        self.resource_id = item_id or ""
        self.cloud_provider = cloud_provider or ""
        self.cloud_name = cloud_name or ""
        self.service_name = service_name or ""
        self.affected_resource = affected_resource or ""
        self.details = details or ""
        self.context = context  # "cloud" | "code" | None

        # Cloud-only flow: no git operations needed
        if self.context == "cloud":
            self.git_remote_url = ""
            self.branch = branch
            self.clone_path = ""
            self.git_manager = None
        else:
            self.git_remote_url = resolve_repo_url(
                platform, organization, repository, azure_organization
            )
            self.branch = branch
            self.clone_path = self._get_cloned_path(
                branch, rule, file_path, line_no, vulnerability_id, remediation_id
            )
            self.git_manager = GitRepoManager(
                repo_url=self.git_remote_url,
                branch=branch,
                clone_path=self.clone_path,
                token=git_token,
            )

        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )

    # ── Network map flow (artifact_sha based) ─────────────────────────────────

    def _can_fetch_networkmap(self) -> bool:
        return bool(
            settings.CSPM_MCP_BASE_URL and self.artifact_sha and self.context != "cloud"
        )

    def _extract_resource_params(
        self, networkmap_response: NetworkMapResponse
    ) -> Dict[str, str]:
        """Extract cloudProvider, cloudAccountName and first resource id from network map."""
        params: Dict[str, str] = {}
        if not networkmap_response.data.deployments:
            return params
        dep = networkmap_response.data.deployments[0]
        params["cloudProvider"] = dep.cloudProvider
        params["cloudAccountName"] = dep.cloudAccountName
        if dep.graph and dep.graph.id:
            params["resourceId"] = dep.graph.id
        return params

    def _fetch_networkmap_sync(self) -> Optional[NetworkMapResponse]:
        try:
            client = CspmMcpClient()
            return client.get_network_map(GetNetworkMapParams(sha=self.artifact_sha))
        except CspmMcpClientError as e:
            logger.warning("CSPM MCP networkmap fetch failed: %s", e)
            return None

    def _fetch_blast_radius_sync(self, resource_params: Dict[str, str]) -> str:
        try:
            client = CspmMcpClient()
            params = GetCSPMResourceBlastRadiusParams(
                id=resource_params.get("resourceId"),
                cloudProvider=resource_params.get("cloudProvider"),
                cloudAccountName=resource_params.get("cloudAccountName"),
                maxDepth=3,
            )
            return client.get_cspm_resource_blast_radius(params).model_dump_json()
        except CspmMcpClientError as e:
            logger.warning("CSPM MCP blast-radius fetch failed: %s", e)
            return ""

    # ── Cloud-only flow (resource_id based) ───────────────────────────────────

    def _can_fetch_blast_radius_direct(self) -> bool:
        return bool(
            settings.CSPM_MCP_BASE_URL and self.resource_id and self.context == "cloud"
        )

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_cloned_path(
        self,
        branch: str,
        rule: str,
        file_path: str,
        line_no: int,
        vulnerability_id: str,
        remediation_id: str,
    ) -> str:
        clone_dir = get_clone_directory_name(
            self.git_remote_url, branch, rule, file_path
        )
        return os.path.join(
            DEFAULT_CLONE_TMP_DIRECTORY, DEFAULT_REMEDIATION_SUB_DIR, clone_dir
        )

    # Audit details section for the remediation event
    def _audit_details(self):
        return {
            "vulnerability_id": self.vulnerability_id,
            "agent": settings.REMEDIATION_AGENT,
            "agent_category": "CSPM_agent",
            "context": self.context,
        }

    # ── Main flow ─────────────────────────────────────────────────────────────

    async def generate_fix(
        self,
        session_id: str = None,
        message_type: str = "start_generate",
        user_message: str = None,
    ):
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())
        streamer = EventStreamer(track_id=track_id)
        succeeded = False
        agent_failed = False
        failure_reason = None
        total_tokens = 0
        claude_session_id = session_id
        self.db_manager.bind_session(session_id)

        try:
            # ── Fetch infrastructure context ──────────────────────────────────
            networkmap = ""
            blast_radius = ""

            if message_type == "start_generate":
                # Audit event for Remediation Request
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=f"CSPM remediation requested for rule {self.rule}"
                    + (
                        f" in {self.git_remote_url} (branch: {self.branch})"
                        if self.context != "cloud"
                        else f" on resource {self.resource_id}"
                    ),
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

                vulnerability_details = {
                    "rule": self.rule,
                    "rule_message": self.rule_message,
                    "file_path": self.file_path,
                    "line_no": self.line_no,
                    "artifact_sha": self.artifact_sha,
                    "commit_sha": self.commit_sha,
                    "item_id": self.resource_id,
                    "cloud_provider": self.cloud_provider,
                    "cloud_name": self.cloud_name,
                    "service_name": self.service_name,
                    "affected_resource": self.affected_resource,
                    "details": self.details,
                    "platform": self.platform,
                    "organization": self.organization,
                    "repository": self.repository,
                    "branch": self.branch,
                }
                await self.db_manager.save_vulnerability(
                    vulnerability_id=self.vulnerability_id,
                    scan_id=self.scan_id,
                    rule_name=self.rule,
                    rule_message=self.rule_message,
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
                    agent_name="CSPM",
                )

                # ── Code flow: clone repo ─────────────────────────────────────────
                if self.context != "cloud":
                    if self.git_manager:
                        yield streamer.emit(
                            "debug", f"Cloning repo {self.git_remote_url}"
                        )

                        is_cloned = None

                        async for result, event in streamer.clone_repo_event(self.git_manager):
                            if event is not None:
                                yield event
                            else:
                                is_cloned = result
                        if not is_cloned:
                            raise Exception(
                                "Repository could not be cloned. Check URL or access rights."
                            )
                        yield streamer.emit("debug", "Repo cloned successfully")

                    if (
                        self.clone_path
                        and not os.path.exists(self.clone_path)
                        and self.git_manager
                    ):
                        raise Exception(
                            f"Cloned directory not found for repository {self.git_remote_url}"
                        )

                # Audit event for Remediation Started
                audit.emit_event(
                    event_name=audit.REMEDIATION_STARTED_EVENT,
                    status=audit.EVENT_STARTED,
                    message="CSPM remediation processing started",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

                if self._can_fetch_networkmap():
                    # Standard flow: networkmap → resource params → blast radius
                    yield streamer.emit(
                        "debug", "Fetching infrastructure context from CSPM MCP..."
                    )
                    try:
                        nm_resp = await asyncio.to_thread(self._fetch_networkmap_sync)
                        if nm_resp:
                            networkmap = nm_resp.model_dump_json()
                            resource_params = self._extract_resource_params(nm_resp)
                            if resource_params:
                                blast_radius = await asyncio.to_thread(
                                    self._fetch_blast_radius_sync, resource_params
                                )
                        yield streamer.emit("debug", "Infrastructure context fetched")
                    except Exception as e:
                        logger.warning("Live fetch from CSPM MCP failed: %s", e)
                        yield streamer.emit(
                            "debug",
                            f"Infrastructure fetch failed: {e}. Proceeding without context.",
                        )

                elif self._can_fetch_blast_radius_direct():
                    # Cloud flow: fetch blast radius directly using resource_id
                    yield streamer.emit(
                        "debug", "Fetching blast radius for cloud remediation..."
                    )
                    try:
                        blast_radius = await asyncio.to_thread(
                            self._fetch_blast_radius_sync,
                            {
                                "resourceId": self.resource_id,
                                "cloudProvider": self.cloud_provider,
                                "cloudAccountName": self.cloud_name,
                            },
                        )
                        if blast_radius:
                            yield streamer.emit("debug", "Blast radius fetched")
                        else:
                            yield streamer.emit(
                                "debug",
                                "Blast radius fetch returned empty. Proceeding with details only.",
                            )
                    except Exception as e:
                        logger.warning("Direct blast-radius fetch failed: %s", e)
                        yield streamer.emit(
                            "debug",
                            f"Blast radius fetch failed: {e}. Proceeding with details only.",
                        )

            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            agent = get_cspm_agent(
                provider=settings.REMEDIATION_AGENT,
                clone_path=self.clone_path,
                rule=self.rule,
                rule_message=self.rule_message,
                file_path=self.file_path,
                line_number=self.line_no,
                networkmap=networkmap,
                blast_radius=blast_radius,
                context=self.context,
                resource_id=self.resource_id,
                affected_resource=self.affected_resource,
                details=self.details,
            )

            async for data, event in streamer.stream(
                agent.generate_fix(
                    session_id=session_id,
                    message_type=message_type,
                    user_message=user_message,
                )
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

                if data.get("type") == "content":
                    logger.info(f"[CSPM Agent]\n{data.get('content', '')}")

                # Detect agent-level failures (e.g. usage-limit hit) that the SDK reports
                # via a result message instead of raising an exception, so they get
                # logged to the audit trail even though the stream technically "succeeds".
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

            # it's what routes execution into, the except block below so REMEDIATION_FAILED_EVENT fires instead of REMEDIATION_COMPLETED_EVENT
            if agent_failed:
                raise Exception(failure_reason)

            if self.git_manager and self.clone_path:
                diff = None
                async for result, event in streamer.calculate_diff_event(
                    self.git_manager, self.git_manager.get_current_branch()
                ):
                    if event is not None:
                        yield event
                    else:
                        diff = result

                if diff:
                    yield streamer.emit("diff", diff)

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                Status.FIX_GENERATED,
            )

            succeeded = True

        except Exception as e:
            logger.error(f"Error in CSPM remediation: {e}")

            if not agent_failed:
                yield streamer.emit("error", str(e))

            # Audit event for Remediation Failed
            audit.emit_event(
                event_name=audit.REMEDIATION_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"CSPM remediation failed: {str(e)}",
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
                    "agent_name": "CSPM",
                    "tokens_used": total_tokens,
                    "session_id": claude_session_id,
                },
            )

            # Audit event for Remediation completed
            if succeeded and message_type == "start_generate":
                audit.emit_event(
                    event_name=audit.REMEDIATION_COMPLETED_EVENT,
                    status=audit.EVENT_SUCCESS,
                    message="CSPM remediation processing completed",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

    async def cleanup(self):
        streamer = EventStreamer()
        if self.git_manager:
            self.git_manager.cleanup_repo()
            yield streamer.emit("debug", "Cleaned up the cloned repository")
        yield streamer.emit("done")
