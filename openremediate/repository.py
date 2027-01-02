import os
import subprocess
from pathlib import Path


class GitRepository:
    """Git commands scoped to a checkout and execution environment."""

    def __init__(self, path, *, env=None, timeout=30):
        self.path = path
        self.timeout = timeout
        self.env = env if env is not None else {
            **os.environ, "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0",
        }

    def run(self, *args, input_text=None, errors='replace'):
        try:
            return subprocess.run(
                ["git", *args], cwd=self.path, env=self.env, input=input_text,
                capture_output=True, text=True, encoding="utf-8",
                errors=errors, timeout=self.timeout, check=False,
            )
        except FileNotFoundError as error:
            raise ValueError("OpenRemediate requires Git on PATH.") from error

    @staticmethod
    def error(result):
        return ValueError(result.stderr.strip() or f"Git exited with {result.returncode}")

    def output(self, *args):
        result = self.run(*args)
        if result.returncode:
            raise self.error(result)
        return result.stdout.rstrip("\n")

    def root(self):
        return Path(self.output("rev-parse", "--show-toplevel")).resolve()

    def tree_blobs(self, revision):
        listing = self.output("ls-tree", "-r", "-l", "-z", revision)
        for entry in filter(None, listing.split("\0")):
            fields, _, path = entry.partition("\t")
            mode, kind, object_id, size = fields.split()
            if kind == "blob":
                yield path, mode, object_id, int(size)

    def provenance(self):
        probe = self.run("rev-parse", "--is-inside-work-tree")
        if probe.returncode:
            if probe.returncode == 128 and probe.stderr.startswith("fatal: not a git repository"):
                return {"commit_sha": None, "working_tree": "not_git"}
            raise self.error(probe)
        if probe.stdout.strip() != "true":
            return {"commit_sha": None, "working_tree": "not_git"}

        head = self.run("rev-parse", "--verify", "--quiet", "HEAD^{commit}")
        if head.returncode not in (0, 1):
            raise self.error(head)
        status = self.run(
            "status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"
        )
        if status.returncode:
            raise self.error(status)
        return {
            "commit_sha": head.stdout.strip() if head.returncode == 0 else None,
            "working_tree": "dirty" if status.stdout else "clean",
        }
