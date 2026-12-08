import hashlib
import json
import subprocess
from importlib.resources import as_file, files
from pathlib import PurePosixPath

from .repository import git_provenance


def normalize_finding(finding, target):
    path = scan_relative_path(finding["path"], target)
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


def scan_relative_path(value, target):
    path = PurePosixPath(value)
    return path.relative_to(target.as_posix()) if path.is_absolute() else path


def scan_files(target, *, expected=None, required_path=None, env=None):
    with as_file(files("openremediate").joinpath("rules.yml")) as rules:
        ruleset_sha256 = hashlib.sha256(rules.read_bytes()).hexdigest()
        if expected and ruleset_sha256 != expected["ruleset_sha256"]:
            raise ValueError("The bundled ruleset digest differs from the original scan.")
        result = subprocess.run(
            [
                "semgrep", "scan", "--config", str(rules), "--json",
                "--strict", "--metrics=off", "--disable-version-check",
                "--no-rewrite-rule-ids", "--", ".",
            ],
            cwd=target,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"Semgrep exited with {result.returncode}")

    report = json.loads(result.stdout)
    if report["errors"]:
        raise ValueError("Semgrep reported scan errors: " + json.dumps(report["errors"]))
    if expected and report["version"] != expected["scanner_version"]:
        raise ValueError("Semgrep reported a different version from the original scan.")
    if required_path is not None and not any(
        scan_relative_path(path, target).as_posix() == required_path
        for path in report["paths"]["scanned"]
    ):
        raise ValueError(f"Semgrep did not scan the finding's file: {required_path}")
    findings = [normalize_finding(finding, target) for finding in report["results"]]
    findings.sort(key=lambda entry: (entry["path"], entry["start"]["offset"], entry["fingerprint"]))
    return {
        "scanner_version": report["version"],
        "ruleset_sha256": ruleset_sha256,
    }, findings


def scan(target):
    provenance = git_provenance(target)
    scanner, findings = scan_files(target)
    return {
        "schema_version": 2,
        "provenance": {**provenance, **scanner},
        "findings": findings,
    }
