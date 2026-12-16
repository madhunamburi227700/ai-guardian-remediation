from abc import ABC, abstractmethod
from typing import Optional

from ai_guardian_remediation.common.commit_author import CommitAuthor


def http_status_from_exception(exc: BaseException):
    """Best-effort HTTP status from an SCM client exception (PyGithub exposes
    ``.status``; requests/msrest-style errors expose ``.response.status_code``).
    Only the number is returned, never the message (which may hold request data)."""
    status = getattr(exc, "status", None)
    if status is None:
        status = getattr(getattr(exc, "response", None), "status_code", None)
    return status if isinstance(status, int) else None


class SCMProvider(ABC):
    @abstractmethod
    def create_pull_request(self, **kwargs) -> str:
        pass

    def get_commit_author(self) -> Optional[CommitAuthor]:
        """Who owns the token, as a git author the host can link to their account.

        None when the host cannot say; the commit then carries the service's own identity.
        """
        return None


def get_git_provider(provider_type, repo_url, clone_path, token):
    
    # github, bitbucket, azure provider selection
    if provider_type == "github":
        from ai_guardian_remediation.common.scm_providers.github import GithubProvider
        return GithubProvider(repo_url, clone_path, token)
    elif provider_type == "bitbucket":
        from ai_guardian_remediation.common.scm_providers.bitbucket import BitbucketProvider
        return BitbucketProvider(repo_url, clone_path, token)
    elif provider_type == "azure":
        from ai_guardian_remediation.common.scm_providers.azure_devops import AzureDevOpsProvider
        return AzureDevOpsProvider(repo_url, clone_path, token)
    else:
        raise ValueError(f"Unsupported provider: {provider_type}")
