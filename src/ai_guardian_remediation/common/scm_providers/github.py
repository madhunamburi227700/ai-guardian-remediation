from urllib.parse import urlparse
import logging
from github import Github

import time

from ai_guardian_remediation.common.scm_providers.base import (
    SCMProvider,
    http_status_from_exception,
)

logger = logging.getLogger(__name__)


class GithubProvider(SCMProvider):
    def __init__(self, repo_url, clone_path, token=None):
        self.repo_url = repo_url
        self.clone_path = clone_path
        self.token = token

    @staticmethod
    def extract_owner_repo(url):
        parsed = urlparse(url)
        path = parsed.path
        if path.endswith(".git"):
            path = path[:-4]
        return path.strip("/")

    def create_pull_request(self, target_branch, source_branch, title, body) -> str:
        try:
            started = time.monotonic()
            gh_token = Github(self.token)
            owner_repo = GithubProvider.extract_owner_repo(self.repo_url)
            gh_repo = gh_token.get_repo(owner_repo)

            pr = gh_repo.create_pull(
                title=title, body=body, head=source_branch, base=target_branch
            )
            logger.info(
                "GitHub pull request created",
                extra={
                    "provider": "github",
                    "outcome": "success",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "pr_url": pr.html_url,
                },
            )
            return pr.html_url
        except Exception as e:
            status = http_status_from_exception(e)
            logger.error(
                "GitHub pull request failed%s",
                f" (HTTP {status})" if status else "",
                extra={
                    "provider": "github",
                    "outcome": "failure",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "status": status,
                    "error_type": type(e).__name__,
                },
            )
            msg = f"Could not create pull request: (details hidden for security)"
            raise Exception(msg)
