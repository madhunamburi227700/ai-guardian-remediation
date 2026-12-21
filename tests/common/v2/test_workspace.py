"""The whole v2 source flow, on a real working copy: mount -> scratch copy -> patch -> ``git apply --check``.

These check that the patch is accepted on a fresh checkout of the scanned
commit, the mount is unchanged after the run, a path outside SOURCE_CODE_ROOT is refused, and a
commit missing from the working copy fails with an error that names it.
"""
import os
import subprocess

import pytest

from ai_guardian_remediation.common.v2.errors import ErrorCode, RemediationError
from ai_guardian_remediation.common.v2.source.workspace import (
    V2_REMEDIATION_SUB_DIR,
    prepare_workspace,
)

from .conftest import git, snapshot, status


@pytest.fixture
def scratch(tmp_path):
    return str(tmp_path / "clone-tmp")


def _prepare(mount, scratch, commit=None, path=None, **kwargs):
    return prepare_workspace(
        path or mount.rel,
        commit,
        workspace_id=kwargs.pop("workspace_id", "run-1"),
        root=str(mount.root),
        scratch_root=scratch,
        **kwargs,
    )


def _prepare_error(mount, scratch, **kwargs):
    with pytest.raises(RemediationError) as info:
        _prepare(mount, scratch, **kwargs)
    return info.value


def test_the_copy_is_checked_out_at_the_scanned_commit(mount, scratch):
    with _prepare(mount, scratch, commit=mount.commits[0]) as workspace:
        workspace.clone()
        assert workspace.base_commit == mount.commits[0]
        assert git(workspace.clone_path, "rev-parse", "HEAD") == mount.commits[0]
        assert "v1" in open(os.path.join(workspace.clone_path, "app.py")).read()


def test_a_short_sha_is_expanded_to_the_full_sha(mount, scratch):
    with _prepare(mount, scratch, commit=mount.commits[1][:7]) as workspace:
        workspace.clone()
        assert workspace.base_commit == mount.commits[1]
        assert git(workspace.clone_path, "rev-parse", "HEAD") == mount.commits[1]


def test_no_commit_uses_the_working_copys_current_commit_and_reports_it(mount, scratch):
    with _prepare(mount, scratch) as workspace:
        workspace.clone()
        assert workspace.base_commit == mount.commits[-1]
        assert git(workspace.clone_path, "rev-parse", "HEAD") == mount.commits[-1]


def test_the_copy_lives_under_clone_tmp_in_its_own_folder(mount, scratch):
    workspace = _prepare(mount, scratch, workspace_id="abc")
    assert workspace.clone_path == os.path.join(scratch, V2_REMEDIATION_SUB_DIR, "abc")


def test_a_mount_on_a_detached_head_works(mount, scratch):
    git(mount.path, "checkout", "-q", "--detach", mount.commits[1])
    with _prepare(mount, scratch, commit=mount.commits[0]) as workspace:
        workspace.clone()
        assert git(workspace.clone_path, "rev-parse", "HEAD") == mount.commits[0]


def test_a_commit_on_another_branch_than_the_checked_out_one_works(mount, scratch):
    git(mount.path, "checkout", "-q", "-b", "feature")
    (mount.path / "app.py").write_text("VERSION = 'feature'\n")
    git(mount.path, "commit", "-qam", "feature work")
    feature_commit = git(mount.path, "rev-parse", "HEAD")
    git(mount.path, "checkout", "-q", "main")
    with _prepare(mount, scratch, commit=feature_commit) as workspace:
        workspace.clone()
        assert git(workspace.clone_path, "rev-parse", "HEAD") == feature_commit


def test_a_commit_that_no_branch_reaches_can_still_be_checked_out(mount, scratch):
    git(mount.path, "checkout", "-q", "--detach", mount.commits[2])
    (mount.path / "app.py").write_text("VERSION = 'orphan'\n")
    git(mount.path, "commit", "-qam", "orphan")
    orphan = git(mount.path, "rev-parse", "HEAD")
    git(mount.path, "checkout", "-q", "main")  # nothing points at the orphan commit now
    with _prepare(mount, scratch, commit=orphan) as workspace:
        workspace.clone()
        assert git(workspace.clone_path, "rev-parse", "HEAD") == orphan


# ---- the done criterion: a patch that applies on a fresh checkout of the scanned commit -------


def test_a_patch_from_the_copy_applies_on_a_fresh_checkout_of_the_commit(mount, scratch):
    with _prepare(mount, scratch, commit=mount.commits[1], workspace_id="work") as work:
        work.clone()
        (open(os.path.join(work.clone_path, "app.py"), "a")).write("FIXED = True\n")
        with open(os.path.join(work.clone_path, "new_file.py"), "w") as handle:
            handle.write("print('new')\n")
        patch = work.git_manager.build_patch(work.base_commit)

    assert "FIXED = True" in patch
    assert "new_file.py" in patch  # a plain `git diff` would leave the new file out
    assert patch.endswith("\n")

    with _prepare(mount, scratch, commit=mount.commits[1], workspace_id="fresh") as fresh:
        fresh.clone()
        ok, message = fresh.git_manager.apply_patch(patch, check_only=True)
        assert ok, message
        ok, message = fresh.git_manager.apply_patch(patch)
        assert ok, message
        assert "FIXED = True" in open(os.path.join(fresh.clone_path, "app.py")).read()
        assert os.path.exists(os.path.join(fresh.clone_path, "new_file.py"))


def test_the_patch_does_not_apply_on_a_different_commit_that_changed_the_same_lines(mount, scratch):
    # "A patch made against a1b2c3 may fail on a newer commit that changed the same lines."
    with _prepare(mount, scratch, commit=mount.commits[0], workspace_id="work") as work:
        work.clone()
        with open(os.path.join(work.clone_path, "app.py"), "w") as handle:
            handle.write("VERSION = 'patched'\n")
        patch = work.git_manager.build_patch(work.base_commit)

    with _prepare(mount, scratch, commit=mount.commits[2], workspace_id="newer") as newer:
        newer.clone()
        ok, message = newer.git_manager.apply_patch(patch, check_only=True)
        assert ok is False
        assert message  # git says why


def test_the_mount_is_unchanged_after_a_whole_run(mount, scratch):
    before = snapshot(mount.root)
    status_before = status(mount.path)

    with _prepare(mount, scratch, commit=mount.commits[0]) as workspace:
        workspace.clone()
        with open(os.path.join(workspace.clone_path, "app.py"), "a") as handle:
            handle.write("# edited in the scratch copy\n")
        workspace.git_manager.build_patch(workspace.base_commit)

    assert snapshot(mount.root) == before
    assert status(mount.path) == status_before == ""


def test_edits_in_the_copy_never_reach_the_mount(mount, scratch):
    with _prepare(mount, scratch) as workspace:
        workspace.clone()
        with open(os.path.join(workspace.clone_path, "app.py"), "w") as handle:
            handle.write("changed\n")
    assert (mount.path / "app.py").read_text() == "VERSION = 'v3'\n"


def test_the_copy_has_no_remote_credentials_and_points_at_the_mount(mount, scratch):
    with _prepare(mount, scratch) as workspace:
        workspace.clone()
        assert git(workspace.clone_path, "remote", "get-url", "origin") == f"file://{mount.path}"


# ---- cleanup ---------------------------------------------------------------------------------


def test_leaving_the_with_block_removes_the_copy(mount, scratch):
    with _prepare(mount, scratch) as workspace:
        workspace.clone()
        assert os.path.isdir(workspace.clone_path)
    assert not os.path.exists(workspace.clone_path)


def test_the_copy_is_removed_even_when_the_run_fails(mount, scratch):
    with pytest.raises(RuntimeError):
        with _prepare(mount, scratch) as workspace:
            workspace.clone()
            raise RuntimeError("agent crashed")
    assert not os.path.exists(workspace.clone_path)


def test_cleanup_is_safe_when_nothing_was_cloned_and_when_called_twice(mount, scratch):
    workspace = _prepare(mount, scratch)
    workspace.cleanup()
    workspace.clone()
    workspace.cleanup()
    workspace.cleanup()
    assert not os.path.exists(workspace.clone_path)


# ---- refusals --------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["../../etc", "..", "/etc", "payments/../../.."])
def test_a_path_outside_the_root_is_refused(mount, scratch, path):
    assert _prepare_error(mount, scratch, path=path).code == ErrorCode.PATH_OUTSIDE_ROOT
    assert not os.path.exists(scratch)  # nothing was created


def test_a_symlink_out_of_the_mount_is_refused(tmp_path, mount, scratch):
    outside = tmp_path / "secrets"
    outside.mkdir()
    (mount.root / "link").symlink_to(outside)
    assert _prepare_error(mount, scratch, path="link").code == ErrorCode.PATH_OUTSIDE_ROOT


def test_a_missing_commit_fails_with_an_error_that_names_it(mount, scratch):
    error = _prepare_error(mount, scratch, commit="a1b2c3d4")
    assert error.code == ErrorCode.COMMIT_NOT_FOUND
    assert "a1b2c3d4" in error.message
    assert not os.path.exists(scratch)  # failed before any copy was made


def test_a_folder_that_is_not_a_git_working_copy_is_refused(mount, scratch):
    (mount.root / "plain").mkdir()
    (mount.root / "plain" / "app.py").write_text("x = 1\n")
    assert _prepare_error(mount, scratch, path="plain").code == ErrorCode.NOT_A_GIT_REPO


def test_a_missing_folder_is_refused(mount, scratch):
    assert _prepare_error(mount, scratch, path="orders").code == ErrorCode.PATH_NOT_FOUND


def test_an_unmounted_root_is_refused(tmp_path, scratch):
    with pytest.raises(RemediationError) as info:
        prepare_workspace(
            "payments", None, root=str(tmp_path / "not-mounted"), scratch_root=scratch
        )
    assert info.value.code == ErrorCode.SOURCE_ROOT_NOT_AVAILABLE


def test_the_root_defaults_to_the_source_code_root_setting(mount, scratch, monkeypatch):
    from ai_guardian_remediation.config import settings

    monkeypatch.setattr(settings, "SOURCE_CODE_ROOT", str(mount.root))
    workspace = prepare_workspace("payments", None, scratch_root=scratch)
    assert workspace.source_path == os.path.realpath(mount.path)


def test_check_cloned_fails_when_the_commit_could_not_be_checked_out(mount, scratch):
    # clone_repo still returns True when the commit checkout fails (v1 wants that); v2 must not.
    workspace = _prepare(mount, scratch)
    workspace.git_manager.commit = "0" * 40  # a sha the working copy does not have
    with pytest.raises(RemediationError) as info:
        workspace.clone()
    assert info.value.code == ErrorCode.COMMIT_NOT_FOUND
    workspace.cleanup()


def test_check_cloned_fails_when_the_copy_could_not_be_made(mount, scratch):
    workspace = _prepare(mount, scratch)
    with pytest.raises(RemediationError) as info:
        workspace.check_cloned(False)
    assert info.value.code == ErrorCode.CLONE_FAILED


def test_git_missing_from_the_path_is_not_hidden(mount, scratch, monkeypatch):
    # A broken environment must surface, not look like "not a git repo".
    monkeypatch.setenv("PATH", "")
    with pytest.raises((FileNotFoundError, RemediationError)):
        _prepare(mount, scratch)
