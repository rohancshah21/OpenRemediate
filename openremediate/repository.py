import os
import subprocess


def git(target, *args):
    try:
        return subprocess.run(
            ["git", *args],
            cwd=target,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"},
            timeout=30,
        )
    except FileNotFoundError as error:
        raise ValueError("OpenRemediate requires Git on PATH.") from error


def git_error(result):
    return ValueError(result.stderr.strip() or f"Git exited with {result.returncode}")


def git_provenance(target):
    probe = git(target, "rev-parse", "--is-inside-work-tree")
    if probe.returncode:
        if probe.returncode == 128 and probe.stderr.startswith("fatal: not a git repository"):
            return {"commit_sha": None, "working_tree": "not_git"}
        raise git_error(probe)
    if probe.stdout.strip() != "true":
        return {"commit_sha": None, "working_tree": "not_git"}

    head = git(target, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    if head.returncode not in (0, 1):
        raise git_error(head)
    status = git(
        target, "status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"
    )
    if status.returncode:
        raise git_error(status)
    return {
        "commit_sha": head.stdout.strip() if head.returncode == 0 else None,
        "working_tree": "dirty" if status.stdout else "clean",
    }
