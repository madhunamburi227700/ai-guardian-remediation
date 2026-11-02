from urllib.parse import urlparse
import logging
from atlassian.bitbucket import Cloud

import time

from ai_guardian_remediation.common.scm_providers.base import (
    SCMProvider,
    http_status_from_exception,
)

logger = logging.getLogger(__name__)

class BitbucketProvider(SCMProvider):
    def __init__(self, repo_url: str, clone_path: str, token: str = None):
        self.repo_url = repo_url
        self.clone_path = clone_path
        self.token = token

    @staticmethod
    def extract_workspace_repo(url: str):
        """Extract workspace and repo slug from Bitbucket URL."""
        parsed = urlparse(url)
        path = parsed.path.strip("/")
        if path.endswith(".git"):
            path = path[:-4]
        parts = path.split("/")
        if len(parts) < 2:
            raise ValueError(f"Cannot extract workspace/repo from URL: {url}")
        return parts[0], parts[1]  # workspace, repo_slug

    def create_pull_request(self, target_branch: str, source_branch: str, title: str, body: str) -> str:
        try:
            started = time.monotonic()
            bb = Cloud(token=self.token, cloud=True)
            workspace, repo_slug = self.extract_workspace_repo(self.repo_url)

            repo = bb.workspaces.get(workspace).repositories.get(repo_slug)
            pr = repo.pullrequests.create(
                title=title,
                source_branch=source_branch,
                destination_branch=target_branch,
                description=body,
                close_source_branch=True,
            )

            pr_url = pr.get_data("links")["html"]["href"]
            logger.info(
                "Bitbucket pull request created",
                extra={
                    "provider": "bitbucket",
                    "outcome": "success",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "pr_url": pr_url,
                },
            )
            return pr_url

        except Exception as e:
            status = http_status_from_exception(e)
            logger.error(
                "Bitbucket pull request failed%s",
                f" (HTTP {status})" if status else "",
                extra={
                    "provider": "bitbucket",
                    "outcome": "failure",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "status": status,
                    "error_type": type(e).__name__,
                },
            )
            msg = "Could not create Bitbucket pull request: (details hidden for security)"
            raise Exception(msg)