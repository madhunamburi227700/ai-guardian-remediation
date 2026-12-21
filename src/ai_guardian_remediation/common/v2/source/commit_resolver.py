"""Read-only questions to the mounted git working copy.

The mount is never written to, so every call here only reads. Two settings keep git from
touching it: ``GIT_OPTIONAL_LOCKS=0`` stops git from taking optional locks or refreshing the index,
and ``safe.directory`` lets git read a folder owned by another user (a mount often is).
"""
import logging
import os
import re
import subprocess
from typing import Optional

from ai_guardian_remediation.common.v2.errors import ErrorCode, RemediationError

logger = logging.getLogger(__name__)

# 4 to 40 hex characters: a short or a full sha. Anything else (a branch, "HEAD~1", an option such
# as "--upload-pack=...") is refused before it reaches git.
_SHA = re.compile(r"^[0-9a-fA-F]{4,40}$")

_GIT_TIMEOUT_SECONDS = 30


def run_git_readonly(repo_path: str, *args: str) -> subprocess.CompletedProcess:
    """Run ``git -C <repo_path> <args>`` without any chance of writing to the repository."""
    env = dict(
        os.environ,
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
        GIT_CONFIG_NOSYSTEM="1",
    )
    return subprocess.run(
        ["git", "-c", f"safe.directory={repo_path}", "-C", repo_path, *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=_GIT_TIMEOUT_SECONDS,
    )


def is_git_repo(repo_path: str) -> bool:
    """True when ``repo_path`` is a git working copy (or inside one)."""
    result = run_git_readonly(repo_path, "rev-parse", "--is-inside-work-tree")
    return result.returncode == 0 and result.stdout.strip() == "true"


def current_branch(repo_path: str) -> Optional[str]:
    """The checked-out branch name, or ``None`` on a detached HEAD."""
    result = run_git_readonly(repo_path, "symbolic-ref", "--short", "-q", "HEAD")
    name = result.stdout.strip()
    return name if result.returncode == 0 and name else None


def resolve_commit(repo_path: str, commit: Optional[str]) -> str:
    """The full 40-character sha of ``commit`` in the working copy.

    * ``commit`` is ``None`` or blank: the working copy's current commit (``HEAD``).
    * ``commit`` is a short or full sha: it must exist in the working copy, otherwise
      ``COMMIT_NOT_FOUND`` with a message that names it.
    """
    if commit is None or not commit.strip():
        result = run_git_readonly(repo_path, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
        sha = result.stdout.strip()
        if result.returncode != 0 or not sha:
            raise RemediationError(
                ErrorCode.COMMIT_NOT_FOUND, "The working copy has no commit to remediate"
            )
        return sha

    commit = commit.strip()
    if not _SHA.match(commit):
        raise RemediationError(
            ErrorCode.INVALID_COMMIT, f"Commit {commit!r} is not a hexadecimal commit sha"
        )

    # No --quiet here: git reports "ambiguous" on stderr, which we use for a clearer message.
    result = run_git_readonly(repo_path, "rev-parse", "--verify", f"{commit}^{{commit}}")
    sha = result.stdout.strip()
    if result.returncode != 0 or not sha:
        # An abbreviation that matches more than one object also lands here; the message says so.
        if "ambiguous" in (result.stderr or "").lower():
            raise RemediationError(
                ErrorCode.COMMIT_NOT_FOUND, f"Commit {commit} is ambiguous in the working copy"
            )
        raise RemediationError(
            ErrorCode.COMMIT_NOT_FOUND, f"Commit {commit} is not in the working copy"
        )
    return sha
