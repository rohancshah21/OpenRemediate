import argparse
import hashlib
import json
import os
import subprocess
import sys
from importlib.resources import as_file, files
from pathlib import Path, PurePosixPath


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


def normalize_finding(finding, target):
    path = PurePosixPath(finding["path"])
    if path.is_absolute():
        path = path.relative_to(target.as_posix())
    rule_id = finding["check_id"]
    start, end = finding["start"], finding["end"]
    identity = [rule_id, path.as_posix(), start, end]
    fingerprint = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "fingerprint": fingerprint,
        "rule_id": rule_id,
        "path": path.as_posix(),
        "start": start,
        "end": end,
        "severity": finding["extra"]["severity"],
        "message": finding["extra"]["message"],
    }


def scan(target):
    provenance = git_provenance(target)
    with as_file(files("openremediate").joinpath("rules.yml")) as rules:
        ruleset_sha256 = hashlib.sha256(rules.read_bytes()).hexdigest()
        result = subprocess.run(
            [
                "semgrep", "scan", "--config", str(rules), "--json",
                "--strict", "--metrics=off", "--disable-version-check",
                "--no-rewrite-rule-ids", "--", ".",
            ],
            cwd=target,
            capture_output=True,
            text=True,
            timeout=120,
        )
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"Semgrep exited with {result.returncode}")

    report = json.loads(result.stdout)
    if report["errors"]:
        raise ValueError("Semgrep reported scan errors: " + json.dumps(report["errors"]))
    findings = [normalize_finding(finding, target) for finding in report["results"]]
    findings.sort(key=lambda entry: (entry["path"], entry["start"]["offset"], entry["fingerprint"]))
    return {
        "schema_version": 2,
        "provenance": {
            **provenance,
            "scanner_version": report["version"],
            "ruleset_sha256": ruleset_sha256,
        },
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(prog="openremediate")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Scan an authorized local directory")
    scan_parser.add_argument("path", type=Path)
    args = parser.parse_args()
    target = args.path.resolve()
    if not target.is_dir():
        scan_parser.error(f"expected an existing local directory: {target}")

    try:
        report = scan(target)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"Scan failed: {error}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
