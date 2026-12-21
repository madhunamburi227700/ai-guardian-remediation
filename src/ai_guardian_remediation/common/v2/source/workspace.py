"""A scratch copy of the caller's mounted source code, for one remediation run.

The mount is never written to. A run works on its own copy, made by the existing ``GitRepoManager``
with ``file://<mount path>`` as the remote and no token (nothing to leak, nothing to ask Veracode
for). The copy is checked out at the commit that was scanned, and removed when the run ends.

Typical use, from a service::

    workspace = prepare_workspace(path, commit, workspace_id=remediation_id)
    try:
        # the clone runs in a thread; ``clone_repo_event`` adds heartbeats while it does
        async for result, event in streamer.clone_repo_event(workspace.git_manager):
            ...
        workspace.check_cloned(result)
        ...  # agent edits workspace.clone_path; workspace.git_manager.build_patch(workspace.base_commit)
    finally:
        workspace.cleanup()
"""
import logging
import os
import uuid
from typing import Optional

from ai_guardian_remediation.common.git_manager import GitRepoManager
from ai_guardian_remediation.common.scheduler.task_cleanup import CLONE_TMP_DIRECTORY
from ai_guardian_remediation.common.v2.errors import ErrorCode, RemediationError
from ai_guardian_remediation.common.v2.source import commit_resolver
from ai_guardian_remediation.common.v2.source.path_guard import resolve_under_root
from ai_guardian_remediation.config import settings

logger = logging.getLogger(__name__)

# Under clone-tmp so the existing two-hourly sweep removes copies a crashed run left behind.
V2_REMEDIATION_SUB_DIR = "v2-remediation"


class SourceWorkspace:
    """The scratch copy and what is known about it. Build one with ``prepare_workspace``."""

    def __init__(self, source_path: str, base_commit: str, git_manager: GitRepoManager):
        self.source_path = source_path  # the folder in the mount (read only)
        self.base_commit = base_commit  # the full sha every patch is made against
        self.git_manager = git_manager

    @property
    def clone_path(self) -> str:
        """The scratch folder the agent edits."""
        return self.git_manager.clone_path

    def clone(self) -> None:
        """Copy the mount into the scratch folder and check out ``base_commit`` (blocking)."""
        self.check_cloned(self.git_manager.clone_repo())

    def check_cloned(self, cloned: Optional[bool]) -> None:
        """Turn the result of ``clone_repo`` into an error the run can report.

        ``clone_repo`` returns True even when the scanned commit could not be checked out (v1 stays
        on the branch head). For v2 that is wrong: a patch made on another commit may not apply, so
        it is a failure.
        """
        if not cloned:
            raise RemediationError(
                ErrorCode.CLONE_FAILED, "The source code could not be copied from the mount"
            )
        if not self.git_manager.on_scanned_commit:
            raise RemediationError(
                ErrorCode.COMMIT_NOT_FOUND,
                f"Commit {self.base_commit} could not be checked out from the working copy",
            )

    def cleanup(self) -> None:
        """Remove the scratch copy. Safe to call twice, and when the clone never happened."""
        self.git_manager.cleanup_repo()

    def __enter__(self) -> "SourceWorkspace":
        return self

    def __exit__(self, *exc_info) -> None:
        self.cleanup()


def prepare_workspace(
    path: str,
    commit: Optional[str] = None,
    *,
    workspace_id: Optional[str] = None,
    root: Optional[str] = None,
    scratch_root: Optional[str] = None,
) -> SourceWorkspace:
    """Check the request's ``path`` and ``commit`` and set up a scratch copy (not cloned yet).

    Raises ``RemediationError`` with a stable code when the path leaves ``SOURCE_CODE_ROOT``, does
    not exist, is not a git working copy, or when the commit is not in it. All checks only read
    the mount.

    ``workspace_id`` names the scratch folder (use the remediation id). ``root`` and
    ``scratch_root`` default to ``SOURCE_CODE_ROOT`` and ``clone-tmp``; tests pass their own.
    """
    source_path = resolve_under_root(root or settings.SOURCE_CODE_ROOT, path)

    if not commit_resolver.is_git_repo(source_path):
        raise RemediationError(
            ErrorCode.NOT_A_GIT_REPO, f"The path {path!r} is not a git working copy"
        )

    base_commit = commit_resolver.resolve_commit(source_path, commit)
    # On a detached HEAD there is no branch name; the clone then takes HEAD and the commit
    # checkout does the real work.
    branch = commit_resolver.current_branch(source_path)

    clone_path = os.path.join(
        scratch_root or CLONE_TMP_DIRECTORY,
        V2_REMEDIATION_SUB_DIR,
        workspace_id or str(uuid.uuid4()),
    )
    git_manager = GitRepoManager(
        repo_url=f"file://{source_path}",
        clone_path=clone_path,
        branch=branch,
        token=None,
        commit=base_commit,
        safe_directory=source_path,
    )
    logger.info(
        "Prepared source workspace",
        extra={"base_commit": base_commit, "branch": branch, "requested_commit": commit},
    )
    return SourceWorkspace(source_path, base_commit, git_manager)
