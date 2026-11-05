import logging
from urllib.parse import urlparse, unquote, quote
import requests

from azure.devops.connection import Connection
from azure.devops.v7_1.git.models import GitPullRequest
from msrest.authentication import BasicAuthentication

import time

from ai_guardian_remediation.common.utils import build_azure_repo_url
from ai_guardian_remediation.common.scm_providers.base import (
    SCMProvider,
    http_status_from_exception,
)

logger = logging.getLogger(__name__)


class AzureDevOpsProvider(SCMProvider):
    def __init__(self, repo_url: str, clone_path: str, token: str = None):
        self.repo_url = repo_url
        self.clone_path = clone_path
        self.token = token
        self.organization, self.project, self.repository = (
            self.extract_org_project_repo(repo_url)
        )

    @staticmethod
    def extract_org_project_repo(url: str):
        """
        Expects: https://dev.azure.com/{organization}/{project}/_git/{repository}
        (also handles an embedded username, e.g. https://org@dev.azure.com/...)
        """
        parsed = urlparse(url)
        path = unquote(parsed.path).strip("/")
        if path.endswith(".git"):
            path = path[:-4]

        parts = path.split("/")
        # parts == [organization, project, "_git", repository]
        if len(parts) < 4 or parts[2] != "_git":
            raise ValueError(f"Cannot extract organization/project/repo from URL: {url}")

        return parts[0], parts[1], parts[3]

    def _org_url(self) -> str:
        return f"https://dev.azure.com/{quote(self.organization, safe='')}"

    def _get_git_client(self):
        organization_url = self._org_url()
        # Azure DevOps PAT auth: username can be empty/anything, PAT is the password.
        credentials = BasicAuthentication("", self.token)
        connection = Connection(base_url=organization_url, creds=credentials)
        return connection.clients.get_git_client()

    def create_pull_request(self, target_branch: str, source_branch: str, title: str, body: str) -> str:
        try:
            started = time.monotonic()
            git_client = self._get_git_client()

            pr = GitPullRequest(
                source_ref_name=f"refs/heads/{source_branch}",
                target_ref_name=f"refs/heads/{target_branch}",
                title=title,
                description=body,
            )

            created_pr = git_client.create_pull_request(
                git_pull_request_to_create=pr,
                repository_id=self.repository,
                project=self.project,
            )

            pr_url = (
                build_azure_repo_url(self.organization, self.project, self.repository)
                + f"/pullrequest/{created_pr.pull_request_id}"
            )
            logger.info(
                "Azure DevOps pull request created",
                extra={
                    "provider": "azure",
                    "outcome": "success",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "pr_url": pr_url,
                },
            )
            return pr_url

        except Exception as e:
            status = http_status_from_exception(e)
            logger.error(
                "Azure DevOps pull request failed%s",
                f" (HTTP {status})" if status else "",
                extra={
                    "provider": "azure",
                    "outcome": "failure",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "status": status,
                    "error_type": type(e).__name__,
                },
            )
            msg = "Could not create Azure DevOps pull request: (details hidden for security)"
            raise Exception(msg)