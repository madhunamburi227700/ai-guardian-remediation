"""GitRepoManager against real local repositories (no network, no mocks), so a
GitPython or git CLI behaviour change shows up here instead of as a swallowed
"details hidden" log line."""
import subprocess

import pytest

from ai_guardian_remediation.common.git_manager import GitRepoManager

IDENTITY = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture(autouse=True)
def _identity(monkeypatch):
    for key, value in IDENTITY.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def remote(tmp_path):
    """Bare 'origin' on branch main with a single commit, plus its tip SHA."""
    seed = tmp_path / "seed"
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "-b", "main", str(seed)], check=True)
    (seed / "app.py").write_text("print('hi')\n")
    _git(seed, "add", ".")
    _git(seed, "commit", "-qm", "init")
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)], check=True)
    return bare, _git(seed, "rev-parse", "HEAD")


def _manager(remote, tmp_path, **kwargs):
    bare, _ = remote
    kwargs.setdefault("branch", "main")
    return GitRepoManager(f"file://{bare}", str(tmp_path / "clone"), **kwargs)


def test_get_default_branch(remote, tmp_path):
    assert _manager(remote, tmp_path, branch=None).branch == "main"


def test_get_default_branch_unreachable_remote_returns_none(tmp_path):
    mgr = GitRepoManager(f"file://{tmp_path}/missing.git", str(tmp_path / "c"), branch="x")
    assert mgr.get_default_branch() is None


def test_clone_repo_checks_out_full_sha(remote, tmp_path):
    _, sha = remote
    mgr = _manager(remote, tmp_path, commit=sha)
    assert mgr.clone_repo() is True
    assert mgr.on_scanned_commit is True
    assert _git(mgr.clone_path, "rev-parse", "HEAD") == sha
    assert (tmp_path / "clone" / "app.py").exists()


def test_clone_repo_short_sha_stays_on_branch_head(remote, tmp_path):
    _, sha = remote
    mgr = _manager(remote, tmp_path, commit=sha[:7])
    assert mgr.clone_repo() is True
    assert mgr.on_scanned_commit is False
    assert _git(mgr.clone_path, "rev-parse", "HEAD") == sha


def test_clone_repo_replaces_existing_directory(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    assert mgr.clone_repo() is True
    (tmp_path / "clone" / "stale.txt").write_text("x")
    assert mgr.clone_repo() is True
    assert not (tmp_path / "clone" / "stale.txt").exists()


def test_clone_repo_unknown_branch_returns_false(remote, tmp_path):
    assert _manager(remote, tmp_path, branch="nope").clone_repo() is False


def test_get_current_branch(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    assert mgr.get_current_branch() == "main"


def test_get_current_branch_detached_head_returns_none(remote, tmp_path):
    _, sha = remote
    mgr = _manager(remote, tmp_path, commit=sha)
    mgr.clone_repo()  # checking out the SHA detaches HEAD
    assert mgr.get_current_branch() is None


def test_calculate_branch_diff(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    assert mgr.calculate_branch_diff("main") == ""
    (tmp_path / "clone" / "app.py").write_text("print('changed')\n")
    diff = mgr.calculate_branch_diff("main")
    assert "-print('hi')" in diff and "+print('changed')" in diff


def test_calculate_branch_diff_missing_branch_returns_none(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    assert mgr.calculate_branch_diff("nope") is None


def test_commit_to_branch_commits_and_pushes(remote, tmp_path):
    bare, base_sha = remote
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    (tmp_path / "clone" / "app.py").write_text("print('fixed')\n")
    (tmp_path / "clone" / "new.txt").write_text("new\n")

    mgr.commit_to_branch("fix/branch", "remediate")

    assert mgr.get_current_branch() == "fix/branch"
    pushed = _git(bare, "rev-parse", "fix/branch")
    assert pushed != base_sha
    assert _git(bare, "log", "-1", "--format=%s", "fix/branch") == "remediate"
    assert set(_git(bare, "ls-tree", "-r", "--name-only", "fix/branch").split()) == {
        "app.py",
        "new.txt",
    }


def test_commit_to_branch_missing_clone_raises(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    with pytest.raises(FileNotFoundError):
        mgr.commit_to_branch("fix/branch", "msg")


def test_commit_to_branch_push_failure_raises_runtime_error(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    _git(mgr.clone_path, "remote", "set-url", "origin", f"file://{tmp_path}/gone.git")
    with pytest.raises(RuntimeError):
        mgr.commit_to_branch("fix/branch", "msg")


def test_cleanup_repo(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    mgr.cleanup_repo()
    assert not (tmp_path / "clone").exists()
