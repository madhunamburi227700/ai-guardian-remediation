"""Keep a caller-supplied path inside ``SOURCE_CODE_ROOT``.

The path in a request comes from outside, so ``../../etc`` or a symlink that points out of the mount
must never reach files outside the mounted code. Checks run in this order, and the
confinement check comes before the existence check so a path outside the root never reveals
whether it exists.
"""
import os

from ai_guardian_remediation.common.v2.errors import ErrorCode, RemediationError


def _has_parent_segment(path: str) -> bool:
    # Both separators: the mount may be used from Windows-style callers, and ".." is never needed.
    return ".." in path.replace("\\", "/").split("/")


def resolve_under_root(root: str, path: str) -> str:
    """Return the real absolute path of ``path`` under ``root``, or raise ``RemediationError``.

    ``path`` is relative to ``root``. ``"."`` means the root itself. The result is a directory.
    """
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        raise RemediationError(ErrorCode.INVALID_PATH, "The path must be a non-empty relative path")

    if os.path.isabs(path) or _has_parent_segment(path):
        raise RemediationError(
            ErrorCode.PATH_OUTSIDE_ROOT, "The path must stay inside the source code root"
        )

    if not root or not os.path.isdir(root):
        raise RemediationError(
            ErrorCode.SOURCE_ROOT_NOT_AVAILABLE, "The source code root is not available"
        )
    real_root = os.path.realpath(root)

    # realpath follows symlinks, so a link inside the mount that points outside is caught below.
    real_path = os.path.realpath(os.path.join(real_root, path))
    if os.path.commonpath([real_root, real_path]) != real_root:
        raise RemediationError(
            ErrorCode.PATH_OUTSIDE_ROOT, "The path must stay inside the source code root"
        )

    if not os.path.isdir(real_path):
        raise RemediationError(ErrorCode.PATH_NOT_FOUND, f"The path {path!r} was not found")

    return real_path
