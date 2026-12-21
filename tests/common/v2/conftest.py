"""Fixtures for the v2 source helpers: a real git working copy standing in for the mount."""
import os
import subprocess
from types import SimpleNamespace

import pytest

IDENTITY = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def status(path):
    """``git status --porcelain`` that does not refresh the index: a plain ``git status`` rewrites
    ``.git/index`` when file times are stale, which would make the test itself change the mount."""
    return subprocess.run(
        ["git", "-C", str(path), "status", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
    ).stdout.strip()


def snapshot(root):
    """Name, size and modification time of every file under ``root`` (``.git`` included).

    Comparing two snapshots proves the mount was not written to: no new file, no changed file,
    not even a refreshed index.
    """
    seen = {}
    for folder, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(folder, name)
            stat = os.stat(full)
            seen[os.path.relpath(full, root)] = (stat.st_size, stat.st_mtime_ns)
    return seen


@pytest.fixture(autouse=True)
def _identity(monkeypatch):
    for key, value in IDENTITY.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def source_root(tmp_path):
    """Stands for SOURCE_CODE_ROOT."""
    root = tmp_path / "source-code"
    root.mkdir()
    return root


@pytest.fixture
def mount(source_root):
    """A git working copy ``payments`` under the root, with three commits, on branch main."""
    repo = source_root / "payments"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    commits = []
    for version in ("v1", "v2", "v3"):
        (repo / "app.py").write_text(f"VERSION = '{version}'\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", f"app {version}")
        commits.append(git(repo, "rev-parse", "HEAD"))
    return SimpleNamespace(root=source_root, path=repo, rel="payments", commits=commits)
