"""Shared CLI harness and disposable Git fixtures."""

import io
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from openremediate.cli import main

FIXTURE = Path(__file__).with_name("fixtures") / "greeting.py"
DIFF = (
    "--- a/greeting.py\n+++ b/greeting.py\n@@ -1 +1 @@\n"
    "-greeting = 'hello'\n"
    "+greeting = 'Welcome!'\n"
)


def invoke(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with patch.object(sys, "argv", ["openremediate", *args]), redirect_stdout(stdout), redirect_stderr(stderr):
        code = main()
    return code, stdout.getvalue(), stderr.getvalue()


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True)


def commit_files(repo, message, *paths):
    git(repo, "add", "--", *paths)
    git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", message)


def init_fixture(repo, *paths):
    git(repo, "init", "-q")
    commit_files(repo, "Fixture", *paths)
    return git(repo, "rev-parse", "HEAD").strip()
