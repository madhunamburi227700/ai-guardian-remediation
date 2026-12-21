"""A caller's path must never reach files outside SOURCE_CODE_ROOT."""
import os

import pytest

from ai_guardian_remediation.common.v2.errors import ErrorCode, RemediationError
from ai_guardian_remediation.common.v2.source.path_guard import resolve_under_root


def _code(root, path):
    with pytest.raises(RemediationError) as info:
        resolve_under_root(str(root), path)
    return info.value.code


def test_a_folder_under_the_root_resolves_to_its_real_path(source_root):
    (source_root / "payments").mkdir()
    assert resolve_under_root(str(source_root), "payments") == os.path.realpath(
        source_root / "payments"
    )


def test_a_nested_folder_resolves(source_root):
    (source_root / "team" / "payments").mkdir(parents=True)
    assert resolve_under_root(str(source_root), "team/payments").endswith("team/payments")


def test_a_dot_means_the_root_itself(source_root):
    assert resolve_under_root(str(source_root), ".") == os.path.realpath(source_root)


@pytest.mark.parametrize(
    "path",
    ["..", "../..", "../../etc", "payments/../..", "a/../../etc", "..\\..\\etc", "payments/.."],
)
def test_parent_segments_are_refused(source_root, path):
    (source_root / "payments").mkdir()
    assert _code(source_root, path) == ErrorCode.PATH_OUTSIDE_ROOT


@pytest.mark.parametrize("path", ["/etc", "/etc/passwd", "/"])
def test_absolute_paths_are_refused(source_root, path):
    assert _code(source_root, path) == ErrorCode.PATH_OUTSIDE_ROOT


def test_an_absolute_path_that_points_inside_the_root_is_still_refused(source_root):
    (source_root / "payments").mkdir()
    assert _code(source_root, str(source_root / "payments")) == ErrorCode.PATH_OUTSIDE_ROOT


def test_a_symlink_that_leaves_the_root_is_refused(tmp_path, source_root):
    outside = tmp_path / "outside"
    outside.mkdir()
    (source_root / "sneaky").symlink_to(outside)
    assert _code(source_root, "sneaky") == ErrorCode.PATH_OUTSIDE_ROOT


def test_a_symlink_to_a_sibling_with_the_same_name_prefix_is_refused(tmp_path, source_root):
    # "/x/source-code-evil" starts with "/x/source-code": a prefix check would let it through.
    evil = tmp_path / "source-code-evil"
    evil.mkdir()
    (source_root / "link").symlink_to(evil)
    assert _code(source_root, "link") == ErrorCode.PATH_OUTSIDE_ROOT


def test_a_symlink_that_stays_inside_the_root_is_allowed(source_root):
    (source_root / "real").mkdir()
    (source_root / "alias").symlink_to(source_root / "real")
    assert resolve_under_root(str(source_root), "alias") == os.path.realpath(source_root / "real")


def test_a_path_outside_the_root_does_not_reveal_whether_it_exists(source_root):
    # Same answer for a real folder and a missing one: confinement is checked before existence.
    assert _code(source_root, "../../etc") == _code(source_root, "../../nothing-here")


def test_a_missing_folder_is_not_found(source_root):
    assert _code(source_root, "nope") == ErrorCode.PATH_NOT_FOUND


def test_a_file_is_not_a_folder(source_root):
    (source_root / "readme.txt").write_text("x")
    assert _code(source_root, "readme.txt") == ErrorCode.PATH_NOT_FOUND


@pytest.mark.parametrize("path", ["", "   ", "a\0b"])
def test_empty_and_nul_paths_are_invalid(source_root, path):
    assert _code(source_root, path) == ErrorCode.INVALID_PATH


def test_a_non_string_path_is_invalid(source_root):
    assert _code(source_root, None) == ErrorCode.INVALID_PATH


def test_a_missing_root_is_reported_as_unavailable(tmp_path):
    assert _code(tmp_path / "not-mounted", "payments") == ErrorCode.SOURCE_ROOT_NOT_AVAILABLE


def test_an_empty_root_setting_is_reported_as_unavailable():
    assert _code("", "payments") == ErrorCode.SOURCE_ROOT_NOT_AVAILABLE
