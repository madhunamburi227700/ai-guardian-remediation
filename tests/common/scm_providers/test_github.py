"""GithubProvider.get_commit_author: who a remediation commit is attributed to (AR-948)."""
from unittest.mock import MagicMock, patch

from ai_guardian_remediation.common.commit_author import CommitAuthor
from ai_guardian_remediation.common.scm_providers.base import SCMProvider
from ai_guardian_remediation.common.scm_providers.github import GithubProvider

GITHUB = "ai_guardian_remediation.common.scm_providers.github.Github"


def _provider():
    return GithubProvider("https://github.com/OpsMx/repo", "/tmp/clone", token="tok")


def _user(login="j-sandy", user_id=12345, name="Sandy J"):
    user = MagicMock()
    user.login, user.id, user.name = login, user_id, name
    return user


def test_author_is_the_token_owner_with_the_noreply_address_github_links():
    with patch(GITHUB) as github:
        github.return_value.get_user.return_value = _user()
        author = _provider().get_commit_author()
    assert author == CommitAuthor("Sandy J", "12345+j-sandy@users.noreply.github.com")


def test_author_falls_back_to_the_login_when_the_profile_has_no_name():
    with patch(GITHUB) as github:
        github.return_value.get_user.return_value = _user(name=None)
        author = _provider().get_commit_author()
    assert author is not None and author.name == "j-sandy"


def test_author_is_read_with_the_providers_token():
    with patch(GITHUB) as github:
        github.return_value.get_user.return_value = _user()
        _provider().get_commit_author()
    github.assert_called_once_with("tok")


def test_author_is_none_when_github_cannot_say(caplog):
    with patch(GITHUB) as github:
        github.return_value.get_user.side_effect = Exception("secret-looking detail")
        author = _provider().get_commit_author()
    assert author is None
    assert "secret-looking detail" not in caplog.text  # only the status is logged


def test_a_provider_that_cannot_say_returns_none_by_default():
    class Other(SCMProvider):
        def create_pull_request(self, **kwargs) -> str:
            return "url"

    assert Other().get_commit_author() is None
