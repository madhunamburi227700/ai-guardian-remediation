import git
import shutil
import os
import re
import base64
import logging
import subprocess
from typing import Optional

from ai_guardian_remediation.common.commit_author import (
    CommitAuthor,
    default_commit_author,
)

logger = logging.getLogger(__name__)

# A full git commit SHA (shallow fetch-by-SHA generally requires the full 40 chars).
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")


# TODO: Refactor to move the provider related stuff outside of this class
class GitRepoManager:
    def __init__(self, repo_url, clone_path, branch=None, token=None,
                 commit: Optional[str] = None, safe_directory: Optional[str] = None):
        self.repo_url = repo_url
        self.clone_path = clone_path
        self.token = token
        self.commit = commit
        # Only for a local source (a mounted working copy): lets git read a folder that
        # another user owns. Left None for every remote clone, so v1 behaves as before.
        self.safe_directory = safe_directory
        # True only if the exact scanned commit was checked out (set by clone_repo).
        # Callers can inspect this to know whether finding line numbers are trustworthy.
        self.on_scanned_commit = False
        self.branch = branch or self.get_default_branch()

    def _git_exec(self, *args):
        git_cmd = git.cmd.Git()
        env = dict(
            os.environ,
            GIT_TERMINAL_PROMPT="0",
            GIT_ASKPASS="",
            GCM_INTERACTIVE="never",
            GIT_CONFIG_NOSYSTEM="1",   # ignore system-level credential.helper overrides
        )
        local_config = (
            ["-c", f"safe.directory={self.safe_directory}"] if self.safe_directory else []
        )

        if self.token:
            if "bitbucket.org" in self.repo_url:
                auth_str = f"x-token-auth:{self.token}"
            elif "dev.azure.com" in self.repo_url or "visualstudio.com" in self.repo_url:
                auth_str = f":{self.token}"
            else:
                auth_str = f"x-access-token:{self.token}"

            b64_auth = base64.b64encode(auth_str.encode()).decode()
            return git_cmd.execute(
                [
                    "git",
                    *local_config,
                    "-c", f"http.extraHeader=Authorization: Basic {b64_auth}",
                    "-c", "credential.helper=",   # explicitly empty, overrides any configured helper
                    *args,
                ],
                env=env,
            )
        else:
            return git_cmd.execute(["git", *local_config, *args], env=env)

    def get_default_branch(self) -> str:
        try:
            output = self._git_exec(
                "ls-remote",
                "--symref",
                self.repo_url,
                "HEAD"
            )

            for line in output.splitlines():
                if line.startswith("ref:") and "HEAD" in line:
                    return line.split()[1].split("/")[-1]

            return None

        except Exception:
            logger.error("Failed to get default branch (details hidden)")
            return None


    def clone_repo(self) -> bool:
        if os.path.exists(self.clone_path):
            logger.debug(
                f"Repository already exists at {self.clone_path}. Cleaning it for a fresh clone operation."
            )
            self.cleanup_repo()

        try:
            logger.info(
                f"Cloning repository from {self.repo_url}, branch {self.branch} to {self.clone_path}..."
            )

            cmd = [
                "clone",
                "--depth=1",
                "--single-branch",
            ]

            if self.branch:
                cmd += ["--branch", self.branch]

            cmd += [self.repo_url, self.clone_path]

            self._git_exec(*cmd)

            logger.info(f"Repository successfully cloned to {self.clone_path}.")

            if self.commit:
                self.on_scanned_commit = self._checkout_commit()
                if not self.on_scanned_commit:
                    logger.error(
                        "Commit %s could not be checked out; analysis runs on branch "
                        "%s HEAD and finding line numbers may not match the scan.",
                        self.commit, self.branch,
                    )

            return True

        except Exception:
            logger.error(f"Failed to clone repository: (details hidden for security)")
            return False

    def _checkout_commit(self) -> bool:
        """Check out the exact scanned commit so finding line numbers line up with
        the analyzed code. The shallow clone only contains the branch tip, so fetch
        the specific sha first.

        Returns True if the commit was checked out, False otherwise (the caller then
        stays on branch HEAD). Note: shallow fetch-by-SHA requires the remote to allow
        it (GitHub does; some self-hosted GitLab/Bitbucket/Gitea instances do not) and
        generally needs a full 40-char SHA."""
        if not _FULL_SHA.match(self.commit or ""):
            logger.error(
                "commit %r is not a full 40-char SHA; shallow fetch-by-SHA needs a "
                "full SHA. Staying on branch %s HEAD.", self.commit, self.branch,
            )
            return False
        try:
            self._git_exec(
                "-C", self.clone_path, "fetch", "--depth=1", "origin", self.commit
            )
            self._git_exec("-C", self.clone_path, "checkout", self.commit)
            logger.info(f"Checked out commit {self.commit} in {self.clone_path}.")
            return True
        except Exception:
            logger.error(
                "Could not checkout commit %s (fetch/checkout failed; the remote may "
                "not allow shallow fetch-by-SHA). Staying on branch %s HEAD.",
                self.commit, self.branch,
            )
            return False

    def cleanup_repo(self):
        if os.path.exists(self.clone_path):
            try:
                logger.info(f"Cleaning up the repository at {self.clone_path}...")
                shutil.rmtree(self.clone_path)
                logger.info("Repository cleaned up successfully.")
            except Exception:
                logger.error(f"Failed to clean up repository: (details hidden for security)")
        else:
            logger.info("No repository found to clean up.")

    def calculate_branch_diff(self, branch_name):
        try:
            repo = git.Repo(self.clone_path)
            if branch_name not in repo.heads:
                raise ValueError(
                    f"Branch '{branch_name}' does not exist in the repository."
                )

            branch = repo.heads[branch_name]
            return repo.git.diff(branch.commit)
        except Exception:
            logger.error(f"Failed to calculate diff for branch '{branch_name}': (details hidden for security)")
            return None

    def get_current_branch(self):
        try:
            repo = git.Repo(self.clone_path)
            return repo.active_branch.name
        except TypeError:
            logger.error("Detached HEAD state: Not currently on any branch.")
            return None
        except Exception:
            logger.error(f"Failed to get the current branch: (details hidden for security)")
            return None

    def build_patch(self, base_commit: str) -> Optional[str]:
        """The working tree's changes since ``base_commit`` as a patch ``git apply`` accepts.

        Unlike ``calculate_branch_diff`` this includes **new files** (they are staged first) and
        binary changes, and it does not need a branch: after a checkout of a commit the clone is on
        a detached HEAD. Returns ``""`` when nothing changed and ``None`` when git failed.
        """
        try:
            repo = git.Repo(self.clone_path)
            repo.git.add(A=True)
            # Keep the final newline: a patch without it can be rejected as corrupt.
            return repo.git.diff(
                "--cached", "--binary", base_commit, strip_newline_in_stdout=False
            )
        except Exception:
            logger.error("Failed to build the patch: (details hidden for security)")
            return None

    def reset_to(self, base_commit: str) -> bool:
        """Put the working tree back on ``base_commit``: undo edits, remove new files."""
        try:
            repo = git.Repo(self.clone_path)
            repo.git.reset("--hard", base_commit)
            repo.git.clean("-fd")
            return True
        except Exception:
            logger.error("Failed to reset the working tree: (details hidden for security)")
            return False

    def apply_patch(self, diff: str, check_only: bool = False) -> tuple[bool, str]:
        """Apply ``diff`` to the working tree, or only check that it would apply.

        Returns ``(ok, message)``. ``message`` is git's own explanation when ``ok`` is False (for
        example which hunk failed); it holds file paths from the code, never credentials.
        """
        args = ["git", "-C", self.clone_path, "apply"]
        if check_only:
            args.append("--check")
        args.append("-")
        try:
            result = subprocess.run(
                args,
                input=diff.encode(),
                capture_output=True,
                env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1"),
                timeout=60,
            )
        except Exception:
            logger.error("Failed to run git apply: (details hidden for security)")
            return False, "git apply could not be run"
        if result.returncode == 0:
            return True, ""
        return False, result.stderr.decode(errors="replace").strip()

    # TODO: The pushing business should be moved to the other class that handles PR creation
    def changed_files(self) -> list[str]:
        """Paths the agent changed in the working tree, including new files. Empty when it cannot tell."""
        try:
            status = git.Repo(self.clone_path).git.status("--porcelain", "-z")
        except Exception:
            logger.error("Failed to list the changed files: (details hidden for security)")
            return []
        paths = []
        entries = iter(status.split("\0"))
        for entry in entries:
            if len(entry) < 4:
                continue
            paths.append(entry[3:])
            if entry[0] in "RC":  # a rename or copy is followed by its source path
                next(entries, None)
        return paths

    def commit_to_branch(
        self,
        branch: str,
        commit_message: str,
        author: Optional[CommitAuthor] = None,
    ):
        if not os.path.exists(self.clone_path):
            msg = "Cloned repository directory does not exist (may have been deleted)"
            logger.error(msg)
            raise FileNotFoundError(msg)

        repo = git.Repo(self.clone_path)

        try:
            repo.git.checkout("HEAD", b=branch)
            repo.git.add(A=True)
            actor = author or default_commit_author()
            git_actor = git.Actor(actor.name, actor.email)
            repo.index.commit(commit_message, author=git_actor, committer=git_actor)

            self._git_exec(
                "-C", self.clone_path,
                "push",
                "origin",
                f"{branch}:{branch}"
            )

        except Exception:
            msg = f"Failed to push changes to branch '{branch}': (details hidden for security)"
            logger.error(msg)
            raise RuntimeError(msg)


    @staticmethod
    def cleanup_all_repos(folder_path):
        if os.path.exists(folder_path):
            try:
                logger.info(
                    f"Cleaning up all repositories in the folder: {folder_path}..."
                )
                for item in os.listdir(folder_path):
                    item_path = os.path.join(folder_path, item)
                    if os.path.isdir(item_path):
                        shutil.rmtree(item_path)
                        logger.info(f"Cleaned up repository: {item_path}")
                logger.info("All repositories cleaned up successfully.")
            except Exception:
                logger.error(f"Failed to clean up repositories in the folder: (details hidden for security)")
        else:
            logger.error(f"Folder {folder_path} does not exist.")