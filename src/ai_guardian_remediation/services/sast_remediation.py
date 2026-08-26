import os
import logging
import uuid
from typing import Optional

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.email_manager import EmailManager
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.core.agents.sast_remediation import (
    DEFAULT_CLONE_TMP_DIRECTORY,
    DEFAULT_REMEDIATION_SUB_DIR,
)
from ai_guardian_remediation.config import settings

from ai_guardian_remediation.core.agents.sast_remediation.factory import get_sast_agent
from ai_guardian_remediation.common.git_manager import GitRepoManager
from ai_guardian_remediation.common.utils import (
    get_clone_directory_name,
    create_branch_name_for_sast_remediation,
    resolve_repo_url,
)
from ai_guardian_remediation.common.scm_providers.base import get_git_provider
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.remediation import Status
from ai_guardian_remediation.audit import client as audit


pr_template = """### Pull Request — Semgrep Rule Fix

- Rule ID: {rule}
- Rule Message: {rule_message}
- File Path: {file_path}
- Line: {line_no}
"""


class SASTRemediationService:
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
        git_token: str,  # token for GitRepoManager
        vulnerability_id: str,
        remediation_id: str = None,
        hub_id: str = None,
        user_email: Optional[str] = None,
        azure_organization: Optional[str] = None,
    ):
        # TODO: Verify that this url is github and is able to get the root url
        # TODO: Some initial checks
        self.git_remote_url = resolve_repo_url(platform, organization, repository, azure_organization)
        self.branch = branch
        self.git_token = git_token
        self.clone_path = self._get_cloned_path(
            branch, rule, file_path, line_no, vulnerability_id, remediation_id
        )
        self.file_path = file_path
        self.rule = rule
        self.rule_message = rule_message
        self.line_no = line_no
        self.remediation_id = remediation_id
        self.vulnerability_id = vulnerability_id
        self.hub_id = hub_id
        self.provider = platform.lower()
        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )
        self.email_manager = EmailManager(user_email, "SAST")

        # Git operations
        self.git_manager = GitRepoManager(
            repo_url=self.git_remote_url,
            branch=branch,
            clone_path=self.clone_path,
            token=git_token,  # token passed here
        )

        # Agent needs SCM secret for MCP/GitHub commands
        self.agent = get_sast_agent(
            provider=settings.REMEDIATION_AGENT,
            clone_path=self.clone_path,
            repo_url=self.git_remote_url,
            branch=branch,
            file_path=file_path,
            line_number=line_no,
            rule=rule,
            rule_message=rule_message,
            scm_secret=self.git_token,
        )

    def _get_cloned_path(
        self, branch, rule, file_path, line_no, vulnerability_id, remediation_id
    ):
        clone_dir = get_clone_directory_name(
            self.git_remote_url,
            branch,
            rule,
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
            "agent_category": "SAST_agent",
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

                # Audit event for remediation requested
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=f"SAST remediation requested for rule {self.rule} in {self.git_remote_url} (branch: {self.branch})",
                    track_id=track_id,
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )

                yield streamer.emit(
                    "debug", f"The repo {self.git_remote_url} is about to be cloned"
                )

                is_cloned = self.git_manager.clone_repo()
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
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )

                yield streamer.emit(
                    "debug", f"The repo {self.git_remote_url} has been cloned"
                )

            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            if not os.path.exists(self.clone_path):
                raise Exception(
                    f"The cloned directory could not be found for repository {self.git_remote_url}"
                )

            async for data in self.agent.generate_fix(
                session_id, message_type, user_message
            ):
                if data.get("type") == "system":
                    self.vulnerability_id = data["data"]["session_id"]
                if message_type == "start_generate":
                    await self.db_manager.save_remediation(
                        self.remediation_id,
                        self.vulnerability_id,
                        self.hub_id,
                        Status.STARTED,
                        {"pr_link": "", "fix_branch": "", "conversation": None, "agent": "SAST"},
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

                # Audit event for remediation failed
                audit.emit_event(
                    event_name=audit.REMEDIATION_FAILED_EVENT,
                    status=audit.EVENT_ERROR,
                    message=f"Remediation failed: {failure_reason}",
                    track_id=track_id,
                    team_id=self.hub_id,
                    details=self._audit_details(),
                )
            else:
                diff: str = self.git_manager.calculate_branch_diff(
                    self.git_manager.get_current_branch()
                )
                if diff:
                    yield streamer.emit("diff", diff)

                await self.db_manager.save_remediation(
                    self.remediation_id,
                    self.vulnerability_id,
                    self.hub_id,
                    Status.FIX_GENERATED if diff else Status.FIX_PENDING,
                )

                succeeded = True

        except Exception as e:
            logging.error(f"Error in streaming: {str(e)}")
            yield streamer.emit("error", str(e))

            # Audit event for remediation failed
            audit.emit_event(
                event_name=audit.REMEDIATION_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"Remediation failed: {str(e)}",
                track_id=track_id,
                team_id=self.hub_id,
                details=self._audit_details(),
            )

        finally:
            yield streamer.emit("done")
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                None,
                {"conversation": streamer.all(), "agent": "SAST"},
            )

    async def process_approval(self):
        streamer = EventStreamer()
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())

        try:
            yield streamer.emit("debug", "Starting the process of creating a PR")

            fix_branch = create_branch_name_for_sast_remediation(
                self.rule, self.line_no
            )
            self.git_manager.commit_to_branch(
                fix_branch, f"fix: {self.rule}-{self.line_no}"
            )

            scm_provider = get_git_provider(
                provider_type=self.provider,
                repo_url=self.git_remote_url,
                clone_path=self.clone_path,
                token=self.git_token,
            )

            pr_link = scm_provider.create_pull_request(
                target_branch=self.branch,
                source_branch=fix_branch,
                title=f"fix: semgrep-{self.rule}",
                body=pr_template.format(
                    file_path=self.file_path,
                    rule=self.rule,
                    rule_message=self.rule_message,
                    line_no=self.line_no,
                ),
            )

            # Audit event for remediation completed — fired only once the PR
            # has actually been raised, so REMEDIATION_COMPLETED.
            audit.emit_event(
                event_name=audit.REMEDIATION_COMPLETED_EVENT,
                status=audit.EVENT_SUCCESS,
                message="Remediation processing completed",
                track_id=track_id,
                team_id=self.hub_id,
                details=self._audit_details(),
            )

            # Audit event for PR creation success
            audit.emit_event(
                event_name=audit.PR_RAISED_EVENT,
                status=audit.EVENT_SUCCESS,
                message=f"Pull request created: {pr_link}",
                track_id=track_id,
                team_id=self.hub_id,
                details=self._audit_details(),
            )

            yield streamer.emit("debug", f"PR {pr_link} has been created.")

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                Status.PR_RAISED,
                {"pr_link": pr_link, "fix_branch": fix_branch},
            )

            self.email_manager.send_approval_notification(
                {
                    "repository": self.git_remote_url,
                    "branch": fix_branch,
                    "pr_url": pr_link,
                    "finding": self.rule,
                }
            )

            if self.git_manager:
                self.git_manager.cleanup_repo()

        except Exception as e:
            yield streamer.emit("error", str(e))

            # Audit event for PR creation failure
            audit.emit_event(
                event_name=audit.PR_RAISED_FAILED_EVENT,
                status=audit.EVENT_ERROR,
                message=f"Failed to create pull request: {str(e)}",
                track_id=track_id,
                team_id=self.hub_id,
                details=self._audit_details(),
            )
        finally:
            yield streamer.emit("done")
            # if self.git_manager:
            #     self.git_manager.cleanup_repo()
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                None,
                {"conversation": streamer.all()},
            )

    async def cleanup(self):
        streamer = EventStreamer()
        if self.git_manager:
            self.git_manager.cleanup_repo()
            yield streamer.emit("debug", "Cleaned up the cloned repository")
        yield streamer.emit("done")
