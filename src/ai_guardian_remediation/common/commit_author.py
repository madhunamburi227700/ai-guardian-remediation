"""The identity a remediation commit carries.

The service runs as a container user with no git identity, so a commit made without one is
authored by `appuser@<pod name>`. GitHub cannot match that address to an account and shows the
commit's author as a ghost (AR-948). A commit always gets an explicit author instead.
"""
from dataclasses import dataclass

from ai_guardian_remediation.config import settings


@dataclass(frozen=True)
class CommitAuthor:
    name: str
    email: str


def default_commit_author() -> CommitAuthor:
    """The service's own identity, for hosts that cannot say who owns the token."""
    return CommitAuthor(
        name=settings.GIT_COMMIT_AUTHOR_NAME, email=settings.GIT_COMMIT_AUTHOR_EMAIL
    )
