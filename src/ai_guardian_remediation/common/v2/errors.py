"""One error type for v2, so every layer reports a failure the same way.

A ``RemediationError`` carries a stable ``code`` and a human message. The api layer maps it to an
HTTP status, and a failed run saves ``code`` and ``message`` as its error.
"""


class ErrorCode:
    """Stable error codes. Callers may match on these, so do not rename them."""

    # The caller's path
    INVALID_PATH = "INVALID_PATH"  # empty, not a string, or contains a NUL byte
    PATH_OUTSIDE_ROOT = "PATH_OUTSIDE_ROOT"  # absolute, "..", or a symlink that leaves the root
    PATH_NOT_FOUND = "PATH_NOT_FOUND"  # inside the root, but not an existing folder
    NOT_A_GIT_REPO = "NOT_A_GIT_REPO"  # the folder is not a git working copy

    # The mount itself
    SOURCE_ROOT_NOT_AVAILABLE = "SOURCE_ROOT_NOT_AVAILABLE"  # SOURCE_CODE_ROOT missing or unreadable

    # The scanned commit
    INVALID_COMMIT = "INVALID_COMMIT"  # not a hexadecimal sha
    COMMIT_NOT_FOUND = "COMMIT_NOT_FOUND"  # not in the working copy

    # The scratch copy
    CLONE_FAILED = "CLONE_FAILED"


class RemediationError(Exception):
    """A failure with a stable code. ``str(error)`` is the message."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message

    def __repr__(self) -> str:
        return f"RemediationError(code={self.code!r}, message={self.message!r})"
