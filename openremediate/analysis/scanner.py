import hashlib
import json
import os
import subprocess
from pathlib import PurePosixPath

from openremediate.repository import GitRepository
from openremediate.scope import PYTHON_SUFFIXES, is_python_source
from .source_profile import PUBLIC_PROFILE, PublicSourceProfile


def finding_fingerprint(rule_id, path, start, end):
    identity = [rule_id, path, start, end]
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def normalize_finding(finding, target):
    path = scan_relative_path(finding["path"], target).as_posix()
    rule_id = finding["check_id"]
    start, end = finding["start"], finding["end"]
    return {
        "fingerprint": finding_fingerprint(rule_id, path, start, end),
        "rule_id": rule_id,
        "path": path,
        "start": start,
        "end": end,
        "severity": finding["extra"]["severity"],
        "message": finding["extra"]["message"],
    }


def scan_relative_path(value, target):
    path = PurePosixPath(value)
    return path.relative_to(target.as_posix()) if path.is_absolute() else path


class SemgrepScanner:
    """Run the maintained Python ruleset against one source directory."""

    def __init__(self, target, *, env=None):
        self.target = target
        self.env = env

    def version(self):
        result = subprocess.run(
            ["semgrep", "--version"], cwd=self.target,
            env={**(os.environ if self.env is None else self.env), "SEMGREP_ENABLE_VERSION_CHECK": "0"},
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            raise ValueError(result.stderr.strip() or "Could not determine the Semgrep version.")
        return result.stdout.strip()

    def scan_files(self, *, expected=None, required_path=None, include_suppressed=False):
        target = self.target
        digest = expected["ruleset_sha256"] if expected else None
        config, ruleset_sha256 = PublicSourceProfile().config(digest)
        result = subprocess.run(
            [
                "semgrep", "scan", "--json", "--config", str(config),
                "--strict", "--metrics=off", "--disable-version-check",
                "--no-rewrite-rule-ids",
                *(f"--include=*{suffix}" for suffix in PYTHON_SUFFIXES),
                *(["--disable-nosem"] if include_suppressed else []), "--", ".",
            ],
            cwd=target,
            env=self.env,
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
        scanned = sorted({scan_relative_path(path, target).as_posix()
                          for path in report["paths"]["scanned"] if is_python_source(path)})
        if required_path is not None and required_path not in scanned:
            raise ValueError(f"Semgrep did not scan the finding's file: {required_path}")
        findings = [
            normalize_finding(finding, target)
            for finding in report["results"]
            if is_python_source(finding["path"])
            and finding["extra"].get("metadata", {}).get("category") == "security"
        ]
        findings.sort(key=lambda entry: (entry["path"], entry["start"]["offset"], entry["fingerprint"]))
        return {
            "scanner_version": report["version"],
            "ruleset_sha256": ruleset_sha256,
            "files_scanned": scanned,
            "source_profile": PUBLIC_PROFILE,
        }, findings

    def scan(self):
        repository = GitRepository(self.target, env=self.env)
        provenance = repository.provenance()
        if provenance["working_tree"] != "not_git":
            provenance["scan_root"] = self.target.relative_to(repository.root()).as_posix()
        scanner, findings = self.scan_files()
        return {
            "schema_version": 2,
            "provenance": {**provenance, **scanner},
            "findings": findings,
        }
