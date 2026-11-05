from unittest.mock import MagicMock, patch

from ai_guardian_remediation.common.scm_providers.azure_devops import AzureDevOpsProvider

ENCODED_URL = "https://dev.azure.com/My%20Org/My%20Proj/_git/My%20Repo"


def _provider():
    return AzureDevOpsProvider(ENCODED_URL, "/tmp/clone", token="pat")


def test_parses_decoded_names_from_encoded_url():
    p = _provider()
    assert (p.organization, p.project, p.repository) == ("My Org", "My Proj", "My Repo")


def test_get_git_client_uses_encoded_org_url():
    with patch(
        "ai_guardian_remediation.common.scm_providers.azure_devops.Connection"
    ) as conn:
        _provider()._get_git_client()
    assert conn.call_args.kwargs["base_url"] == "https://dev.azure.com/My%20Org"


def test_create_pull_request_returns_encoded_pr_url():
    p = _provider()
    client = MagicMock()
    client.create_pull_request.return_value.pull_request_id = 42
    with patch.object(AzureDevOpsProvider, "_get_git_client", return_value=client):
        url = p.create_pull_request("main", "fix", "title", "body")
    assert url == f"{ENCODED_URL}/pullrequest/42"
    # API calls get the decoded project/repo names (SDK encodes them itself)
    kwargs = client.create_pull_request.call_args.kwargs
    assert kwargs["project"] == "My Proj" and kwargs["repository_id"] == "My Repo"
