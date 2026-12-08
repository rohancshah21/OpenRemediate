import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

from .context import bounded_text
from .proposal import MAX_DIFF_CHARS, proposal_path, validate_diff
from .rescan import rescan


MAX_PROPOSAL_BYTES = 128 * 1024
MAX_CHECK_OUTPUT_BYTES = 4096
CHECK_TIMEOUT = 60


def add_validation_arguments(parser):
    parser.add_argument("checkout", type=Path)
    parser.add_argument("proposal", type=Path, help="Saved proposal JSON")
    parser.add_argument("--bundle", type=Path, help="Export a new validation bundle")
    parser.add_argument(
        "--check", nargs=argparse.REMAINDER, default=None, metavar="COMMAND",
        help="Trusted check executable and arguments, relative to each disposable checkout",
    )


def run_git(cwd, env, *args, input_text=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, env=env, input=input_text, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=60,
    )


def git_stdout(cwd, env, *args):
    result = run_git(cwd, env, *args)
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"Git {args[0]} failed.")
    return result.stdout.rstrip("\n")


def read_proposal(path):
    with path.open("rb") as proposal_file:
        raw = proposal_file.read(MAX_PROPOSAL_BYTES + 1)
    if len(raw) > MAX_PROPOSAL_BYTES:
        raise ValueError("Proposal exceeds the 128 KiB limit.")
    return json.loads(raw)


def proposal_base(proposal):
    if proposal["schema_version"] != 1:
        raise ValueError("Expected proposal schema_version 1.")
    base = proposal["base_commit"]
    if not isinstance(base, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base):
        raise ValueError("Expected a full Git base commit SHA.")
    return base


def diff_digest(diff):
    return hashlib.sha256(diff.encode("utf-8")).hexdigest()


def apply_patch(checkout, env, path, diff):
    try:
        validate_diff(diff, path)
        entry = git_stdout(checkout, env, "--literal-pathspecs", "ls-files", "--stage", "-z", "--", path)
        mode, _, _ = entry.partition(" ")
        if mode not in {"100644", "100755"}:
            raise ValueError("Patch target must be an existing regular file.")
        result = run_git(checkout, env, "apply", "--index", "--", "-", input_text=diff)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "Git could not apply the patch.")
    except (ValueError, subprocess.TimeoutExpired) as error:
        return {"status": "failed", "diagnostic": str(error)}
    return {"status": "applied"}


def check_result(status, **details):
    return {"status": status, "exit_code": None, **details}


def run_check(checkout, env, command):
    with TemporaryFile() as stdout, TemporaryFile() as stderr:
        try:
            result = subprocess.run(
                command, cwd=checkout, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, timeout=CHECK_TIMEOUT,
            )
            outcome = check_result("passed" if result.returncode == 0 else "failed", exit_code=result.returncode)
        except subprocess.TimeoutExpired:
            outcome = check_result("timed_out", reason=f"Check exceeded {CHECK_TIMEOUT} seconds.")
        except OSError as error:
            outcome = check_result("error", reason=str(error))
        for name, output in (("stdout", stdout), ("stderr", stderr)):
            output.seek(0)
            raw = output.read(MAX_CHECK_OUTPUT_BYTES + 1)
            outcome[name] = raw[:MAX_CHECK_OUTPUT_BYTES].decode("utf-8", errors="replace")
            outcome[f"{name}_truncated"] = len(raw) > MAX_CHECK_OUTPUT_BYTES
        return outcome


def disposable_checkout(parent, env, source, name, revision):
    git_stdout(
        parent, env, "clone", "--quiet", "--shared", "--no-checkout", "--template=",
        "--config", "core.hooksPath=/dev/null", "--", str(source), name,
    )
    checkout = parent / name
    git_stdout(checkout, env, "remote", "remove", "origin")
    git_stdout(checkout, env, "checkout", "--quiet", "--detach", revision)
    return checkout


def validate(checkout, proposal, check):
    revision = proposal_base(proposal)
    path = proposal_path(proposal["path"])
    diff = bounded_text(proposal["diff"], "Proposal diff", MAX_DIFF_CHARS)
    scan_finding = proposal.get("scan_finding")
    # Use the committed files and keep caller Git configuration out of temporary checkouts.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C",
    )
    source = Path(git_stdout(checkout.resolve(), env, "rev-parse", "--show-toplevel"))
    resolved = run_git(source, env, "rev-parse", "--verify", f"{revision}^{{commit}}")
    if resolved.returncode or resolved.stdout.strip() != revision:
        raise ValueError(f"Base commit {revision} is unavailable in the supplied checkout.")

    with TemporaryDirectory(prefix="openremediate-validate-") as directory:
        parent = Path(directory)
        patched = disposable_checkout(parent, env, source, "patched", revision)
        application = apply_patch(patched, env, path, diff)
        applied = application["status"] == "applied"
        base = None
        if check is not None or scan_finding is not None:
            base = disposable_checkout(parent, env, source, "base", revision)
        actual_diff = ""
        if applied and scan_finding is not None:
            actual_diff = git_stdout(
                patched, env, "--literal-pathspecs", "diff", "--cached", "--unified=0",
                "--no-ext-diff", "--no-textconv", "--no-renames", "--", path,
            )
        scanner = rescan(
            base, patched if applied else None, scan_finding,
            proposal.get("finding_origin"), path, revision, actual_diff, env,
        )
        if check is None:
            before = after = check_result("omitted", reason="No behavior check was supplied.")
        else:
            before = run_check(base, env, check)
            after = (
                run_check(patched, env, check)
                if application["status"] == "applied"
                else check_result("skipped", reason="Patch application failed.")
            )

    report = {
        "schema_version": 1,
        "base_commit": revision,
        "diff_sha256": diff_digest(diff),
        "patch_application": application,
        "scanner": scanner,
        "check_command": check,
        "checks": {"base": before, "patched": after},
    }
    success = application["status"] == "applied" and after["status"] in {"passed", "omitted"}
    return report, 0 if success else 1
