import anyio
import os
import time
import uuid
from typing import Optional

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.email_manager import EmailManager
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.common.scm_providers.base import get_git_provider
from ai_guardian_remediation.core.agents.cve_remediation import (
    DEFAULT_CLONE_TMP_DIRECTORY,
    DEFAULT_REMEDIATION_SUB_DIR,
)
from ai_guardian_remediation.config import settings

from ai_guardian_remediation.core.agents.cve_remediation.factory import get_cve_agent
from ai_guardian_remediation.common.claude_sdk import ask_claude_for_text
from ai_guardian_remediation.common.commit_message import (
    CommitFacts,
    build_commit_message,
    pull_request_text,
    summarize_reason,
)
from ai_guardian_remediation.common.git_manager import GitRepoManager

from ai_guardian_remediation.common.utils import (
    get_clone_directory_name,
    resolve_repo_url,
    create_branch_name_for_cve_remediation,
)

import logging

from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.v1.remediation import Status
from ai_guardian_remediation.audit import client as audit

logger = logging.getLogger(__name__)


pr_template = """### Pull Request — CVE Fix

- CVE ID: {cve_id}
- Package: {package}
"""

pr_bulk_template = """### Pull Request — CVE Fix

- CVE IDs: {cve_ids}
- Package: {package}
"""


class CVERemediationService:
    def __init__(
        self,
        cve_id: str,
        package: str,
        git_token: str,
        platform: str,
        organization: str,
        repository: str,
        branch: str,
        vulnerability_id: str,
        remediation_id: Optional[str] = None,
        team_id: Optional[str] = None,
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
        # TODO: Change this for other SCMs
        self.git_remote_url = resolve_repo_url(platform, organization, repository, azure_organization)
        self.platform = platform
        self.organization = organization
        self.repository = repository
        self.cve_id = cve_id
        self.package = package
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
        self.email_manager = EmailManager(user_email, "CVE")

        # Change this
        self.git_token = git_token
        self.clone_path = self._get_cloned_path(
            repository,
            branch,
            cve_id,
            vulnerability_id,
            remediation_id,
        )
        self.provider = platform.lower()
        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )

        self.git_manager = GitRepoManager(
            repo_url=self.git_remote_url,
            branch=branch,
            clone_path=self.clone_path,
            token=git_token,
        )
        self.branch = self.git_manager.branch
        self.agent = get_cve_agent(
            provider=settings.REMEDIATION_AGENT,
            clone_path=self.clone_path,
            repo_url=self.git_remote_url,
            branch=self.branch,
            scm_secret=self.git_token,
        )

    def _get_cloned_path(
        self, repository, branch, cve_id, vulnerability_id, remediation_id
    ):
        clone_dir = get_clone_directory_name(
            self.git_remote_url,
            repository,
            branch,
            cve_id,
            vulnerability_id,
            remediation_id,
        )

        return os.path.join(
            DEFAULT_CLONE_TMP_DIRECTORY, DEFAULT_REMEDIATION_SUB_DIR, clone_dir
        )

    # Audit details section for the remediation event
    def _audit_details(self):
        return {
            "vulnerability_id": self.cve_id,
            "agent": settings.REMEDIATION_AGENT,
            "agent_category": "CVE_agent",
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
            "CVE remediation generate started",
            extra={"agent": "CVE", "cve_id": getattr(self, "cve_id", None) or ",".join(getattr(self, "cve_ids", []) or []), "package": self.package, "remediation_id": self.remediation_id, "vulnerability_id": self.vulnerability_id, "repository": self.git_remote_url, "branch": self.branch, "team_id": self.team_id, "message_type": message_type},
        )

        try:
            if message_type == "start_generate":
                # Audit event for remediation requested
                audit.emit_event(
                    event_name=audit.REMEDIATION_REQUESTED_EVENT,
                    status=audit.EVENT_TRIGGERED,
                    message=f"CVE remediation requested in {self.git_remote_url} (branch: {self.branch})",
                    track_id=track_id,
                    team_id=self.team_id,
                    details=self._audit_details(),
                )

                vulnerability_details = {
                    "cve_id": self.cve_id,
                    "package": self.package,
                    "platform": self.platform,
                    "organization": self.organization,
                    "repository": self.repository,
                    "branch": self.branch,
                }
                await self.db_manager.save_vulnerability(
                    vulnerability_id=self.vulnerability_id,
                    scan_id=self.scan_id,
                    rule_name=self.cve_id,
                    rule_message=self.package,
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
                    agent_name="CVE",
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
                        "The repository could not be cloned, try checking whether the token entered has the right permissions"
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
                self.agent.solutionize(
                    session_id, self.cve_id, self.package, message_type, user_message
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
                # Audit only — no UI emit, no raise. Skip diff/save-as-generated
                # since the agent didn't actually finish successfully.
                logger.error(f"Agent reported failure: {failure_reason}")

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
                    self.git_manager, self.branch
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

        except Exception as e:
            logger.exception(
                "CVE remediation generate failed",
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
                "CVE remediation generate finished",
                extra={"duration_ms": int((time.monotonic() - started) * 1000)},
            )
            done_event = streamer.emit("done")
            # Save the conversation BEFORE the completion marker is sent. A client that stops reading as soon as
            # it sees "done" (or a stream the UI aborts to send the next question) ends this generator at the
            # yield, so anything after it never runs. The commit message is written from this conversation, so
            # a question that is not saved never reaches it. Shielded: a cancelled request still saves.
            with anyio.CancelScope(shield=True):
                await self.db_manager.save_remediation(
                    self.remediation_id,
                    self.vulnerability_id,
                    self.team_id,
                    None,
                    {
                        "conversation": streamer.all(),
                        "agent_name": "CVE",
                        "tokens_used": total_tokens,
                        "session_id": claude_session_id,
                    },
                )
            yield done_event  # Send completion marker

    async def apply_fix(self, session_id: str = None):
        self.db_manager.bind_session(session_id)
        started = time.monotonic()
        logger.info(
            "CVE remediation apply started",
            extra={"agent": "CVE", "cve_id": getattr(self, "cve_id", None) or ",".join(getattr(self, "cve_ids", []) or []), "package": self.package, "remediation_id": self.remediation_id, "vulnerability_id": self.vulnerability_id, "repository": self.git_remote_url, "branch": self.branch, "team_id": self.team_id, "message_type": None},
        )
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())
        streamer = EventStreamer(track_id=track_id)

        try:
            yield streamer.emit("debug", "Starting the process of creating a PR")

            fix_branch = create_branch_name_for_cve_remediation(
                self.cve_id, self.package
            )
            scm_provider = get_git_provider(
                provider_type=self.provider,
                repo_url=self.git_remote_url,
                clone_path=self.clone_path,
                token=self.git_token,
            )

            self.git_manager.commit_to_branch(
                fix_branch, f"fix: {self.cve_id}-{self.package}",
                author=scm_provider.get_commit_author(),
            )

            pr_link = scm_provider.create_pull_request(
                target_branch=self.branch,
                source_branch=fix_branch,
                title=f"fix: cve-{self.cve_id}-{self.package}",
                body=pr_template.format(cve_id=self.cve_id, package=self.package),
            )

            # Audit event for remediation completed — only fires once the PR
            # has actually been created.
            audit.emit_event(
                event_name=audit.REMEDIATION_COMPLETED_EVENT,
                status=audit.EVENT_SUCCESS,
                message="Remediation processing completed",
                track_id=track_id,
                team_id=self.team_id,
                details=self._audit_details(),
            )

            # Audit event for PR raise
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
                    "finding": self.cve_id,
                }
            )

            if self.git_manager:
                self.git_manager.cleanup_repo()

        except Exception as e:
            logger.exception(
                "CVE remediation apply failed",
                extra={"outcome": "failure", "duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("error", str(e))

            # Audit event for Pr failed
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
                "CVE remediation apply finished",
                extra={"duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("done")
            # if self.git_manager:
            #     self.git_manager.cleanup_repo()

            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.team_id,
                None,
                {"conversation": streamer.all()},
            )


class CVEBulkRemediationService(CVERemediationService):
    """
    Handles remediation for multiple CVE/GHSA IDs affecting the same package.

    Passes all IDs to the agent as a comma-separated string so the advisory
    and implementation phases can address them in a single session. Branch
    naming and PR body are adapted for the multi-CVE case.
    """

    def __init__(
        self,
        cve_ids: list[str],
        package: str,
        git_token: str,
        platform: str,
        organization: str,
        repository: str,
        branch: str,
        vulnerability_id: str,
        remediation_id: Optional[str] = None,
        team_id: Optional[str] = None,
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
        self.cve_ids = cve_ids  # must be set before super().__init__ calls _get_cloned_path
        super().__init__(
            cve_id=", ".join(cve_ids),
            package=package,
            git_token=git_token,
            platform=platform,
            organization=organization,
            repository=repository,
            branch=branch,
            vulnerability_id=vulnerability_id,
            remediation_id=remediation_id,
            team_id=team_id,
            user_email=user_email,
            azure_organization=azure_organization,
            scan_id=scan_id,
            scan_type=scan_type,
            project_id=project_id,
            project_name=project_name,
            severity=severity,
            vulnerability_description=vulnerability_description,
            context_type=context_type,
            started_by=started_by,
            integrator_account_id=integrator_account_id,
        )

    def _get_cloned_path(self, repository, branch, cve_id, vulnerability_id, remediation_id):
        # Use only the first CVE ID to keep the clone directory name short and stable.
        return super()._get_cloned_path(
            repository, branch, self.cve_ids[0], vulnerability_id, remediation_id
        )

    def _audit_details(self):
        return {
            "vulnerability_ids": self.cve_ids,
            "agent": settings.REMEDIATION_AGENT,
            "agent_category": "CVE_agent",
        }

    async def _commit_message(self) -> str:
        """The message of the fix commit (AR-947): the facts we control, plus a short reason that a model
        writes from the conversation. Without a reason the message still holds the facts."""
        facts = CommitFacts(
            package=self.package,
            cve_ids=tuple(self.cve_ids),
            changed_files=tuple(self.git_manager.changed_files()),
        )
        reason = await summarize_reason(facts, self.db_manager.get_conversation(), ask_claude_for_text)
        return build_commit_message(facts, reason)

    async def apply_fix(self, session_id: str = None):
        self.db_manager.bind_session(session_id)
        started = time.monotonic()
        logger.info(
            "CVE remediation apply started",
            extra={"agent": "CVE", "cve_id": getattr(self, "cve_id", None) or ",".join(getattr(self, "cve_ids", []) or []), "package": self.package, "remediation_id": self.remediation_id, "vulnerability_id": self.vulnerability_id, "repository": self.git_remote_url, "branch": self.branch, "team_id": self.team_id, "message_type": None},
        )
        streamer = EventStreamer()
        track_id = self.remediation_id or self.vulnerability_id or str(uuid.uuid4())

        try:
            yield streamer.emit("debug", "Starting the process of creating a PR")

            fix_branch = create_branch_name_for_cve_remediation(
                self.cve_ids[0], self.package
            )
            scm_provider = get_git_provider(
                provider_type=self.provider,
                repo_url=self.git_remote_url,
                clone_path=self.clone_path,
                token=self.git_token,
            )

            commit_message = await self._commit_message()
            # Shown so the user can see what will be committed; the UI may ignore an event type it does not know.
            yield streamer.emit("commit_message", commit_message)
            self.git_manager.commit_to_branch(
                fix_branch,
                commit_message,
                author=scm_provider.get_commit_author(),
            )

            cve_ids_str = ", ".join(self.cve_ids)
            # The pull request shows the same text as the commit: the subject as the title, the rest as the body.
            pr_title, pr_body = pull_request_text(
                commit_message,
                f"fix: cve-remediation-{self.package}",
                pr_bulk_template.format(cve_ids=cve_ids_str, package=self.package),
            )
            pr_link = scm_provider.create_pull_request(
                target_branch=self.branch,
                source_branch=fix_branch,
                title=pr_title,
                body=pr_body,
            )

            audit.emit_event(
                event_name=audit.REMEDIATION_COMPLETED_EVENT,
                status=audit.EVENT_SUCCESS,
                message="Remediation processing completed",
                track_id=track_id,
                team_id=self.team_id,
                details=self._audit_details(),
            )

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
                    "finding": cve_ids_str,
                }
            )

            if self.git_manager:
                self.git_manager.cleanup_repo()

        except Exception as e:
            logger.exception(
                "CVE remediation apply failed",
                extra={"outcome": "failure", "duration_ms": int((time.monotonic() - started) * 1000)},
            )
            yield streamer.emit("error", str(e))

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
                "CVE remediation apply finished",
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
