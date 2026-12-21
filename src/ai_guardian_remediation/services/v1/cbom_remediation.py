import os
import time
import logging
import uuid
from typing import Optional

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.email_manager import EmailManager
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.core.agents.cbom_remediation import (
    DEFAULT_CLONE_TMP_DIRECTORY,
    DEFAULT_REMEDIATION_SUB_DIR,
)
from ai_guardian_remediation.config import settings

from ai_guardian_remediation.core.agents.cbom_remediation.factory import get_cbom_agent
from ai_guardian_remediation.common.git_manager import GitRepoManager
from ai_guardian_remediation.common.utils import (
    get_clone_directory_name,
    create_branch_name_for_cbom_remediation,
    resolve_repo_url,
)
from ai_guardian_remediation.common.scm_providers.base import get_git_provider
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.v1.remediation import Status
from ai_guardian_remediation.audit import client as audit

logger = logging.getLogger(__name__)


pr_template = """### Pull Request — Cryptography Migration (CBOM)

- Cryptographic asset: {asset_name}
- Primitive: {primitive}
- Migrated to: {target_algorithm}
- File Path: {file_path}
- Line: {line_no}
- Reason: {reason}
"""


class CBOMRemediationService:
    def __init__(
        self,
        platform: str,
        organization: str,
        repository: str,
        branch: str,
        asset_name: str,
        file_path: str,
        line_no: int,
        git_token: str,  # token for GitRepoManager
        vulnerability_id: str,
        asset_type: Optional[str] = None,
        primitive: Optional[str] = None,
        algorithm_context: Optional[dict] = None,
        target_algorithm: Optional[str] = None,
        remediation_guidance: Optional[str] = None,
        remediation_id: str = None,
        team_id: str = None,
        user_email: Optional[str] = None,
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
        self.git_remote_url = resolve_repo_url(
            platform, organization, repository, azure_organization
        )
        self.platform = platform
        self.organization = organization
        self.repository = repository
        self.branch = branch
        self.git_token = git_token
        self.clone_path = self._get_cloned_path(
            branch, asset_name, file_path, line_no, vulnerability_id, remediation_id
        )
        self.asset_name = asset_name
        self.asset_type = asset_type
        self.primitive = primitive
        self.algorithm_context = algorithm_context or {}
        self.target_algorithm = target_algorithm
        self.remediation_guidance = remediation_guidance
        self.file_path = file_path
        self.line_no = line_no
        self.remediation_id = remediation_id
        self.vulnerability_id = vulnerability_id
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
        self.provider = platform.lower()
        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )
        self.email_manager = EmailManager(user_email, "CBOM")

        # Git operations
        self.git_manager = GitRepoManager(
            repo_url=self.git_remote_url,
            branch=branch,
            clone_path=self.clone_path,
            token=git_token,
        )

        # Agent needs SCM secret for MCP/GitHub commands
        self.agent = get_cbom_agent(
            provider=settings.REMEDIATION_AGENT,
            clone_path=self.clone_path,
            repo_url=self.git_remote_url,
            branch=branch,
            file_path=file_path,
            line_number=line_no,
            asset_name=asset_name,
            asset_type=asset_type,
            primitive=primitive,
            algorithm_context=self.algorithm_context,
            target_algorithm=target_algorithm,
            remediation_guidance=remediation_guidance,
            scm_secret=self.git_token,
        )

    def _get_cloned_path(
        self, branch, asset_name, file_path, line_no, vulnerability_id, remediation_id
    ):
        clone_dir = get_clone_directory_name(
            self.git_remote_url,
            branch,
            asset_name,
            file_path,
            str(line_no),
            vulnerability_id,
            remediation_id,
        )
        return os.path.join(
            DEFAULT_CLONE_TMP_DIRECTORY, DEFAULT_REMEDIATION_SUB_DIR, clone_dir
        )

    # Audit events details section
    def _audit_details(self):
        return {
            "vulnerability_id": self.vulnerability_id,
            "agent": settings.REMEDIATION_AGENT,
            "agent_category": "CBOM_agent",
        }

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
            "CBOM remediation generate started",
            extra={"agent": "CBOM", "remediation_id": self.remediation_id, "vulnerability_id": self.vulnerability_id, "repository": self.git_remote_url, "branch": self.branch, "team_id": self.team_id, "message_type": message_type},
        )

        try:
            if message_type == "start_generate":
                # Audit event for remediation requested
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=f"CBOM remediation requested for crypto asset {self.asset_name} in {self.git_remote_url} (branch: {self.branch})",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

                vulnerability_details = {
                    "asset_name": self.asset_name,
                    "asset_type": self.asset_type,
                    "primitive": self.primitive,
                    "algorithm_context": self.algorithm_context,
                    "target_algorithm": self.target_algorithm,
                    "file_path": self.file_path,
                    "line_no": self.line_no,
                    "platform": self.platform,
                    "organization": self.organization,
                    "repository": self.repository,
                    "branch": self.branch,
                }
                await self.db_manager.save_vulnerability(
                    vulnerability_id=self.vulnerability_id,
                    scan_id=self.scan_id,
                    rule_name=self.asset_name,
                    rule_message=self.remediation_guidance,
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
                    agent_name="CBOM",
                )

                yield streamer.emit(
                    "debug", f"The repo {self.git_remote_url} is about to be cloned"
                )

                clone_started = time.monotonic()
                is_cloned = None
                async for result, event in streamer.clone_repo_event(self.git_manager):
                    if event is not None:
                        yield event
                    else:
                        is_cloned = result
                logger.log(
                    logging.INFO if is_cloned else logging.WARNING,
                    "Repository clone %s",
                    "succeeded" if is_cloned else "failed",
                    extra={
                        "provider": "git",
                        "outcome": "success" if is_cloned else "failure",
                        "duration_ms": int((time.monotonic() - clone_started) * 1000),
                    },
                )
                if not is_cloned:
                    raise Exception(
                        "The repository could not be cloned, check repository URL or access rights"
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

                yield streamer.emit(
                    "debug", f"The repo {self.git_remote_url} has been cloned"
                )

            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            if not os.path.exists(self.clone_path):
                logger.error(f"Could not find cloned directory at {self.clone_path}")
                raise Exception(
                    f"The cloned directory could not be found for repository {self.git_remote_url}"
                )

            async for data, event in streamer.stream(
                self.agent.generate_fix(session_id, message_type, user_message)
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
                logger.error(f"Agent reported failure: {failure_reason}")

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
                    Status.FIX_GENERATED if diff else Status.FIX_PENDING,
                )
                logger.info(
                    "Fix generated" if diff else "Agent finished without producing a diff",
                    extra={
                        "outcome": "success" if diff else "unknown",
                        "has_diff": bool(diff),
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                )

                succeeded = True

        except Exception as e:
            logger.exception(
                "CBOM remediation generate failed",
                extra={"outcome": "failure", "duration_ms": int((time.monotonic() - started) * 1000)},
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
            logger.info(
                "CBOM remediation generate finished",
                extra={"duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("done")
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                None,
                {
                    "conversation": streamer.all(),
                    "agent_name": "CBOM",
                    "tokens_used": total_tokens,
                    "session_id": claude_session_id,
                },
            )

    async def process_approval(self, session_id: str = None):
        self.db_manager.bind_session(session_id)
        started = time.monotonic()
        logger.info(
            "CBOM remediation apply started",
            extra={"agent": "CBOM", "remediation_id": self.remediation_id, "vulnerability_id": self.vulnerability_id, "repository": self.git_remote_url, "branch": self.branch, "team_id": self.team_id, "message_type": None},
        )
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())
        streamer = EventStreamer(track_id=track_id)

        try:
            yield streamer.emit("debug", "Starting the process of creating a PR")

            fix_branch = create_branch_name_for_cbom_remediation(
                self.asset_name, self.line_no
            )
            scm_provider = get_git_provider(
                provider_type=self.provider,
                repo_url=self.git_remote_url,
                clone_path=self.clone_path,
                token=self.git_token,
            )

            self.git_manager.commit_to_branch(
                fix_branch,
                f"fix: migrate {self.asset_name} at {self.file_path}:{self.line_no}",
                author=scm_provider.get_commit_author(),
            )

            pr_link = scm_provider.create_pull_request(
                target_branch=self.branch,
                source_branch=fix_branch,
                title=f"fix: crypto migration — {self.asset_name}",
                body=pr_template.format(
                    asset_name=self.asset_name,
                    primitive=self.primitive or "N/A",
                    target_algorithm=self.target_algorithm or "secure alternative",
                    file_path=self.file_path,
                    line_no=self.line_no,
                    reason=self.remediation_guidance
                    or self.vulnerability_description
                    or "weak/deprecated or quantum-vulnerable cryptography",
                ),
            )

            # Audit event for remediation completed — fired only once the PR
            # has actually been raised.
            audit.emit_event(
                event_name=audit.REMEDIATION_COMPLETED_EVENT,
                status=audit.EVENT_SUCCESS,
                message="Remediation processing completed",
                track_id=track_id,
                team_id=self.team_id,
                details=self._audit_details(),
            )

            # Audit event for PR creation success
            audit.emit_event(
                event_name=audit.PR_RAISED_EVENT,
                status=audit.EVENT_SUCCESS,
                message=f"Pull request created: {pr_link}",
                track_id=track_id,
                team_id=self.team_id,
                details=self._audit_details(),
            )

            logger.info(
                "Pull request raised",
                extra={"outcome": "success", "pr_url": pr_link, "duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("debug", f"PR {pr_link} has been created.")

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                Status.PR_RAISED,
                {"pr_link": pr_link, "fix_branch": fix_branch},
            )

            self.email_manager.send_approval_notification(
                {
                    "repository": self.git_remote_url,
                    "branch": fix_branch,
                    "pr_url": pr_link,
                    "finding": self.asset_name,
                }
            )

            if self.git_manager:
                self.git_manager.cleanup_repo()

        except Exception as e:
            logger.exception(
                "CBOM remediation apply failed",
                extra={"outcome": "failure", "duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("error", str(e))

            # Audit event for PR creation failure
            audit.emit_event(
                event_name=audit.PR_RAISED_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"Failed to create pull request: {str(e)}",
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
            logger.info(
                "CBOM remediation apply finished",
                extra={"duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("done")
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                None,
                {"conversation": streamer.all()},
            )

    async def cleanup(self):
        streamer = EventStreamer()
        if self.git_manager:
            self.git_manager.cleanup_repo()
            yield streamer.emit("debug", "Cleaned up the cloned repository")
        yield streamer.emit("done")
