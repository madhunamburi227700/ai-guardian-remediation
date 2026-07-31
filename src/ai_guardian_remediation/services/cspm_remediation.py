import asyncio
import json
import logging
import os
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
from ai_guardian_remediation.common.utils import get_clone_directory_name, generate_repo_url
from ai_guardian_remediation.config import settings
from ai_guardian_remediation.core.agents.cspm_remediation import (
    DEFAULT_CLONE_TMP_DIRECTORY,
    DEFAULT_REMEDIATION_SUB_DIR,
)
from ai_guardian_remediation.core.agents.cspm_remediation.factory import get_cspm_agent

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.remediation import Status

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
        hub_id: Optional[str] = None,
        user_email: Optional[str] = None,
        item_id: Optional[str] = None,
        cloud_provider: Optional[str] = None,
        cloud_name: Optional[str] = None,
        affected_resource: Optional[str] = None,
        details: Optional[str] = None,
        context: Optional[str] = None,
    ):
        self.rule = rule
        self.rule_message = rule_message
        self.line_no = line_no
        self.file_path = file_path
        self.remediation_id = remediation_id
        self.hub_id = hub_id
        self.vulnerability_id = vulnerability_id
        self.artifact_sha = artifact_sha or ""
        self.commit_sha = commit_sha or ""
        self.resource_id = item_id or ""
        self.cloud_provider = cloud_provider or ""
        self.cloud_name = cloud_name or ""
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
            self.git_remote_url = generate_repo_url(platform, organization, repository)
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
            settings.CSPM_MCP_BASE_URL
            and self.artifact_sha
            and self.context != "cloud"
        )

    def _extract_resource_params(self, networkmap_response: NetworkMapResponse) -> Dict[str, str]:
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
            settings.CSPM_MCP_BASE_URL
            and self.resource_id
            and self.context == "cloud"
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
        return os.path.join(DEFAULT_CLONE_TMP_DIRECTORY, DEFAULT_REMEDIATION_SUB_DIR, clone_dir)

    # ── Main flow ─────────────────────────────────────────────────────────────

    async def generate_fix(
        self,
        session_id: str = None,
        message_type: str = "start_generate",
        user_message: str = None,
    ):
        streamer = EventStreamer()
        try:
            # ── Fetch infrastructure context ──────────────────────────────────
            networkmap = ""
            blast_radius = ""
            
            if message_type == "start_generate":
                # ── Code flow: clone repo ─────────────────────────────────────────
                if self.context != "cloud":
                    if self.git_manager:
                        yield streamer.emit("debug", f"Cloning repo {self.git_remote_url}")
                        is_cloned = self.git_manager.clone_repo()
                        if not is_cloned:
                            raise Exception("Repository could not be cloned. Check URL or access rights.")
                        yield streamer.emit("debug", "Repo cloned successfully")

                    if self.clone_path and not os.path.exists(self.clone_path) and self.git_manager:
                        raise Exception(f"Cloned directory not found for repository {self.git_remote_url}")



                if self._can_fetch_networkmap():
                    # Standard flow: networkmap → resource params → blast radius
                    yield streamer.emit("debug", "Fetching infrastructure context from CSPM MCP...")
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
                        yield streamer.emit("debug", f"Infrastructure fetch failed: {e}. Proceeding without context.")

                elif self._can_fetch_blast_radius_direct():
                    # Cloud flow: fetch blast radius directly using resource_id
                    yield streamer.emit("debug", "Fetching blast radius for cloud remediation...")
                    try:
                        blast_radius = await asyncio.to_thread(self._fetch_blast_radius_sync, {
                            "resourceId": self.resource_id,
                            "cloudProvider": self.cloud_provider,
                            "cloudAccountName": self.cloud_name,
                        })
                        if blast_radius:
                            yield streamer.emit("debug", "Blast radius fetched")
                        else:
                            yield streamer.emit("debug", "Blast radius fetch returned empty. Proceeding with details only.")
                    except Exception as e:
                        logger.warning("Direct blast-radius fetch failed: %s", e)
                        yield streamer.emit("debug", f"Blast radius fetch failed: {e}. Proceeding with details only.")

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

            async for data in agent.generate_fix(
                session_id=session_id,
                message_type=message_type,
                user_message=user_message,
            ):
                yield streamer.emit(raw_data=data)

                if data.get("type") == "content":
                    logger.info(f"[CSPM Agent]\n{data.get('content', '')}")

                if data.get("type") == "system":
                    self.vulnerability_id = data["data"]["session_id"]
                if message_type == "start_generate":
                    await self.db_manager.save_remediation(
                        self.remediation_id,
                        self.vulnerability_id,
                        self.hub_id,
                        Status.STARTED,
                        {"conversation": None, "agent": "CSPM"},
                    )

            if self.git_manager and self.clone_path:
                diff = self.git_manager.calculate_branch_diff(
                    self.git_manager.get_current_branch()
                )
                if diff:
                    yield streamer.emit("diff", diff)

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                Status.FIX_GENERATED,
            )

        except Exception as e:
            logger.error(f"Error in CSPM remediation: {e}")
            yield streamer.emit("error", str(e))
        finally:
            yield streamer.emit("done")
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                None,
                {"conversation": streamer.all(), "agent": "CSPM"},
            )

    async def cleanup(self):
        streamer = EventStreamer()
        if self.git_manager:
            self.git_manager.cleanup_repo()
            yield streamer.emit("debug", "Cleaned up the cloned repository")
        yield streamer.emit("done")