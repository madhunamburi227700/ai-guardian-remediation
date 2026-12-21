"""Reading the mounted working copy: the scanned commit, and proof that nothing is written."""
import subprocess

import pytest

from ai_guardian_remediation.common.v2.errors import ErrorCode, RemediationError
from ai_guardian_remediation.common.v2.source import commit_resolver
from ai_guardian_remediation.common.v2.source.commit_resolver import (
    current_branch,
    is_git_repo,
    resolve_commit,
)

from .conftest import git, snapshot, status


def _error(repo, commit):
    with pytest.raises(RemediationError) as info:
        resolve_commit(str(repo), commit)
    return info.value


def test_no_commit_means_the_working_copy_head(mount):
    assert resolve_commit(str(mount.path), None) == mount.commits[-1]
    assert resolve_commit(str(mount.path), "") == mount.commits[-1]
    assert resolve_commit(str(mount.path), "  ") == mount.commits[-1]


def test_a_full_sha_resolves_to_itself(mount):
    assert resolve_commit(str(mount.path), mount.commits[0]) == mount.commits[0]


def test_a_short_sha_resolves_to_the_full_sha(mount):
    assert resolve_commit(str(mount.path), mount.commits[1][:8]) == mount.commits[1]


def test_an_upper_case_sha_resolves(mount):
    assert resolve_commit(str(mount.path), mount.commits[1].upper()) == mount.commits[1]


def test_a_sha_with_spaces_around_it_resolves(mount):
    assert resolve_commit(str(mount.path), f"  {mount.commits[0]}\n") == mount.commits[0]


def test_a_missing_commit_names_the_commit(mount):
    error = _error(mount.path, "a1b2c3d4")
    assert error.code == ErrorCode.COMMIT_NOT_FOUND
    assert error.message == "Commit a1b2c3d4 is not in the working copy"


def test_a_full_but_unknown_sha_is_not_found(mount):
    error = _error(mount.path, "0" * 40)
    assert error.code == ErrorCode.COMMIT_NOT_FOUND
    assert "0" * 40 in error.message


@pytest.mark.parametrize(
    "value", ["main", "HEAD", "HEAD~1", "--upload-pack=touch /tmp/x", "abc", "zzzz1234", "a b c d"]
)
def test_anything_that_is_not_a_sha_is_refused_before_git_runs(mount, value):
    assert _error(mount.path, value).code == ErrorCode.INVALID_COMMIT


def test_a_sha_that_names_a_tree_not_a_commit_is_not_found(mount):
    tree = git(mount.path, "rev-parse", "HEAD^{tree}")
    assert _error(mount.path, tree).code == ErrorCode.COMMIT_NOT_FOUND


def test_a_repository_without_commits_has_no_head(tmp_path):
    empty = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", "-b", "main", str(empty)], check=True)
    error = _error(empty, None)
    assert error.code == ErrorCode.COMMIT_NOT_FOUND
    assert "no commit" in error.message


def test_an_ambiguous_abbreviation_is_reported_as_ambiguous(mount, monkeypatch):
    def fake(repo_path, *args):
        return subprocess.CompletedProcess(
            args, 128, stdout="", stderr="error: short object ID abcd is ambiguous"
        )

    monkeypatch.setattr(commit_resolver, "run_git_readonly", fake)
    error = _error(mount.path, "abcd")
    assert error.code == ErrorCode.COMMIT_NOT_FOUND
    assert "ambiguous" in error.message


def test_a_working_copy_is_recognised(mount):
    assert is_git_repo(str(mount.path)) is True


def test_a_plain_folder_is_not_a_working_copy(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert is_git_repo(str(plain)) is False


def test_the_checked_out_branch_is_reported(mount):
    assert current_branch(str(mount.path)) == "main"


def test_a_detached_head_has_no_branch(mount):
    git(mount.path, "checkout", "-q", "--detach", mount.commits[1])
    assert current_branch(str(mount.path)) is None


def test_reading_the_mount_changes_nothing_in_it(mount):
    before = snapshot(mount.root)
    status_before = status(mount.path)

    is_git_repo(str(mount.path))
    current_branch(str(mount.path))
    resolve_commit(str(mount.path), None)
    resolve_commit(str(mount.path), mount.commits[0][:7])
    with pytest.raises(RemediationError):
        resolve_commit(str(mount.path), "deadbeef")

    assert snapshot(mount.root) == before
    assert status(mount.path) == status_before


def test_a_folder_owned_by_another_user_is_read_with_safe_directory(mount, monkeypatch):
    # Cannot become another user in a test, so check the flag that makes it work is passed.
    calls = []
    real_run = subprocess.run

    def spy(args, **kwargs):
        calls.append(args)
        return real_run(args, **kwargs)

    monkeypatch.setattr(commit_resolver.subprocess, "run", spy)
    resolve_commit(str(mount.path), None)
    assert ["-c", f"safe.directory={mount.path}"] == calls[0][1:3]


def test_the_unchanged_mount_check_would_notice_a_write(mount):
    # A control: without this, "the mount is unchanged" could pass because the check sees nothing.
    before = snapshot(mount.root)
    (mount.path / "app.py").write_text("changed\n")
    assert snapshot(mount.root) != before
