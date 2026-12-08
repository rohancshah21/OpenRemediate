import argparse
import hashlib
import json
import subprocess
import sys
from importlib.resources import as_file, files
from pathlib import Path, PurePosixPath

from .context import add_context_arguments, build_context
from .proposal import add_proposal_arguments, propose
from .repository import git_provenance
from .validation import add_validation_arguments, validate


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
    context_parser = commands.add_parser("context", help="Read committed source for a finding")
    add_context_arguments(context_parser)
    proposal_parser = commands.add_parser("propose", help="Generate a patch proposal from saved context")
    add_proposal_arguments(proposal_parser)
    validation_parser = commands.add_parser("validate", help="Replay a saved patch and behavior check")
    add_validation_arguments(validation_parser)
    args = parser.parse_args()
    exit_code = 0

    try:
        if args.command == "validate":
            report, exit_code = validate(args)
        elif args.command == "propose":
            report = propose(args)
        else:
            target = args.path.resolve()
            command_parser = {"scan": scan_parser, "context": context_parser}[args.command]
            if not target.is_dir():
                command_parser.error(f"expected an existing local directory: {target}")
            report = scan(target) if args.command == "scan" else build_context(target, args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print(f"{args.command.capitalize()} failed: {error}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
