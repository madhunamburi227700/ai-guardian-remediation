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


# --- the author of a remediation commit (AR-948) ---------------------------------------------
# In the container there is no git identity, so a commit without an explicit author was written
# as appuser@<pod name>, which GitHub shows as a ghost user.

from ai_guardian_remediation.common.commit_author import CommitAuthor  # noqa: E402
from ai_guardian_remediation.config import settings  # noqa: E402


def _commit_identity(bare, branch):
    """author name, author email, committer name, committer email of the commit on the remote."""
    return _git(bare, "log", "-1", "--format=%an|%ae|%cn|%ce", branch)


def _fix_and_commit(remote, tmp_path, **commit_kwargs):
    bare, _ = remote
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    (tmp_path / "clone" / "app.py").write_text("print('fixed')\n")
    mgr.commit_to_branch("fix/cve", "fix: CVE-1-pkg", **commit_kwargs)
    return bare


def test_commit_uses_the_given_author_as_author_and_committer(remote, tmp_path):
    author = CommitAuthor("Ada Lovelace", "12+ada@users.noreply.github.com")
    bare = _fix_and_commit(remote, tmp_path, author=author)
    assert _commit_identity(bare, "fix/cve") == (
        "Ada Lovelace|12+ada@users.noreply.github.com|"
        "Ada Lovelace|12+ada@users.noreply.github.com"
    )


def test_commit_without_an_author_carries_the_service_identity(remote, tmp_path):
    bare = _fix_and_commit(remote, tmp_path)
    expected = f"{settings.GIT_COMMIT_AUTHOR_NAME}|{settings.GIT_COMMIT_AUTHOR_EMAIL}"
    assert _commit_identity(bare, "fix/cve") == f"{expected}|{expected}"


def test_commit_in_a_container_without_a_git_identity_is_not_appuser(
    remote, tmp_path, monkeypatch
):
    # Production: no GIT_* variables and no git config, so git would invent user@hostname.
    for key in IDENTITY:
        monkeypatch.delenv(key)
    empty_home = tmp_path / "home"
    empty_home.mkdir()
    monkeypatch.setenv("HOME", str(empty_home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", "/dev/null")

    bare = _fix_and_commit(remote, tmp_path)

    identity = _commit_identity(bare, "fix/cve")
    assert identity.startswith(settings.GIT_COMMIT_AUTHOR_NAME)
    assert "appuser" not in identity


# --- the files a fix changed (AR-947) ---------------------------------------------------------

def test_changed_files_lists_edited_and_new_files(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    (tmp_path / "clone" / "app.py").write_text("print('changed')\n")
    (tmp_path / "clone" / "uv.lock").write_text("lock\n")
    assert sorted(mgr.changed_files()) == ["app.py", "uv.lock"]


def test_changed_files_is_empty_when_nothing_changed(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    assert mgr.changed_files() == []


def test_changed_files_handles_names_with_spaces_and_renames(remote, tmp_path):
    mgr = _manager(remote, tmp_path)
    mgr.clone_repo()
    clone = tmp_path / "clone"
    (clone / "my file.txt").write_text("x\n")
    _git(clone, "mv", "app.py", "renamed.py")
    assert sorted(mgr.changed_files()) == ["my file.txt", "renamed.py"]


def test_changed_files_is_empty_when_the_folder_is_gone(tmp_path):
    mgr = GitRepoManager(f"file://{tmp_path}/missing.git", str(tmp_path / "gone"), branch="x")
    assert mgr.changed_files() == []


# ---- patches from a scratch copy -----------------------------------------------------


def _cloned(remote, tmp_path, name="clone"):
    bare, sha = remote
    mgr = GitRepoManager(
        f"file://{bare}", str(tmp_path / name), branch="main", commit=sha
    )
    assert mgr.clone_repo()
    return mgr, sha


def test_build_patch_has_edits_and_new_files_and_keeps_the_final_newline(remote, tmp_path):
    mgr, sha = _cloned(remote, tmp_path)
    (tmp_path / "clone" / "app.py").write_text("print('fixed')\n")
    (tmp_path / "clone" / "added.py").write_text("print('new')\n")

    patch = mgr.build_patch(sha)

    assert "print('fixed')" in patch
    assert "added.py" in patch  # plain `git diff` leaves a new file out
    assert patch.endswith("\n")


def test_build_patch_is_empty_when_nothing_changed(remote, tmp_path):
    mgr, sha = _cloned(remote, tmp_path)
    assert mgr.build_patch(sha) == ""


def test_build_patch_works_on_a_detached_head_without_a_branch(remote, tmp_path):
    mgr, sha = _cloned(remote, tmp_path)
    assert mgr.get_current_branch() is None  # why calculate_branch_diff cannot be used here
    (tmp_path / "clone" / "app.py").write_text("x = 1\n")
    assert mgr.build_patch(sha)


def test_a_patch_with_a_binary_file_applies_on_a_fresh_clone(remote, tmp_path):
    mgr, sha = _cloned(remote, tmp_path, "work")
    (tmp_path / "work" / "logo.bin").write_bytes(bytes(range(256)))
    patch = mgr.build_patch(sha)
    assert "GIT binary patch" in patch

    fresh, _ = _cloned(remote, tmp_path, "fresh")
    assert fresh.apply_patch(patch, check_only=True) == (True, "")
    assert fresh.apply_patch(patch) == (True, "")
    assert (tmp_path / "fresh" / "logo.bin").read_bytes() == bytes(range(256))


def test_build_patch_returns_none_when_the_clone_is_missing(remote, tmp_path):
    mgr = _manager(remote, tmp_path)  # never cloned
    assert mgr.build_patch("0" * 40) is None


def test_reset_to_undoes_edits_and_removes_new_files(remote, tmp_path):
    mgr, sha = _cloned(remote, tmp_path)
    (tmp_path / "clone" / "app.py").write_text("changed\n")
    (tmp_path / "clone" / "added.py").write_text("new\n")
    (tmp_path / "clone" / "folder").mkdir()
    (tmp_path / "clone" / "folder" / "inner.py").write_text("new\n")

    assert mgr.reset_to(sha) is True

    assert (tmp_path / "clone" / "app.py").read_text() == "print('hi')\n"
    assert not (tmp_path / "clone" / "added.py").exists()
    assert not (tmp_path / "clone" / "folder").exists()
    assert mgr.build_patch(sha) == ""


def test_reset_to_returns_false_for_an_unknown_commit(remote, tmp_path):
    mgr, _ = _cloned(remote, tmp_path)
    assert mgr.reset_to("0" * 40) is False


def test_apply_patch_check_only_leaves_the_tree_alone(remote, tmp_path):
    work, sha = _cloned(remote, tmp_path, "work")
    (tmp_path / "work" / "app.py").write_text("print('fixed')\n")
    patch = work.build_patch(sha)

    fresh, _ = _cloned(remote, tmp_path, "fresh")
    assert fresh.apply_patch(patch, check_only=True) == (True, "")
    assert (tmp_path / "fresh" / "app.py").read_text() == "print('hi')\n"


def test_apply_patch_says_why_a_patch_does_not_apply(remote, tmp_path):
    work, sha = _cloned(remote, tmp_path, "work")
    (tmp_path / "work" / "app.py").write_text("print('fixed')\n")
    patch = work.build_patch(sha)

    other, _ = _cloned(remote, tmp_path, "other")
    (tmp_path / "other" / "app.py").write_text("print('someone else')\n")  # same line changed
    ok, message = other.apply_patch(patch, check_only=True)

    assert ok is False
    assert "app.py" in message


def test_apply_patch_rejects_garbage(remote, tmp_path):
    mgr, _ = _cloned(remote, tmp_path)
    ok, message = mgr.apply_patch("this is not a patch\n", check_only=True)
    assert ok is False
    assert message


def test_safe_directory_is_passed_to_git_only_when_given(remote, tmp_path, mocker):
    execute = mocker.patch("git.cmd.Git.execute", return_value="")
    bare, _ = remote

    GitRepoManager(f"file://{bare}", str(tmp_path / "a"), branch="main")._git_exec("status")
    assert "safe.directory" not in " ".join(execute.call_args.args[0])

    GitRepoManager(
        f"file://{bare}", str(tmp_path / "b"), branch="main", safe_directory="/source-code/x"
    )._git_exec("status")
    assert execute.call_args.args[0][:3] == ["git", "-c", "safe.directory=/source-code/x"]


def test_safe_directory_and_a_token_can_be_used_together(remote, tmp_path, mocker):
    execute = mocker.patch("git.cmd.Git.execute", return_value="")
    bare, _ = remote
    GitRepoManager(
        f"file://{bare}", str(tmp_path / "c"), branch="main", token="t", safe_directory="/s"
    )._git_exec("status")
    command = execute.call_args.args[0]
    assert "safe.directory=/s" in command
    assert any(part.startswith("http.extraHeader=") for part in command)
