import hashlib
import json
import os
import subprocess
from contextlib import contextmanager
from importlib.resources import as_file, files
from pathlib import PurePosixPath

from .repository import GitRepository
from .source_profile import PublicSourceProfile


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
    """Run the bundled rules against one source directory."""

    def __init__(self, target, *, env=None, profile=None):
        self.target = target
        self.env = env
        self.profile = profile

    def version(self):
        result = subprocess.run(
            ["semgrep", "--version"], cwd=self.target,
            env={**(os.environ if self.env is None else self.env), "SEMGREP_ENABLE_VERSION_CHECK": "0"},
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            raise ValueError(result.stderr.strip() or "Could not determine the Semgrep version.")
        return result.stdout.strip()

    @contextmanager
    def _configs(self):
        with as_file(files("openremediate").joinpath("rules.yml")) as bundled:
            if self.profile is None:
                yield [bundled], hashlib.sha256(bundled.read_bytes()).hexdigest()
            else:
                with PublicSourceProfile().configs(bundled) as configs:
                    yield configs

    def scan_files(self, *, expected=None, required_path=None, include_suppressed=False):
        target = self.target
        with self._configs() as (configs, ruleset_sha256):
            if expected and ruleset_sha256 != expected["ruleset_sha256"]:
                raise ValueError("The ruleset digest differs from the original scan.")
            result = subprocess.run(
                [
                    "semgrep", "scan", "--json",
                    *(item for config in configs for item in ("--config", str(config))),
                    "--strict", "--metrics=off", "--disable-version-check",
                    "--no-rewrite-rule-ids",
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
        scanned = sorted({scan_relative_path(path, target).as_posix() for path in report["paths"]["scanned"]})
        if required_path is not None and required_path not in scanned:
            raise ValueError(f"Semgrep did not scan the finding's file: {required_path}")
        findings = [normalize_finding(finding, target) for finding in report["results"]]
        findings.sort(key=lambda entry: (entry["path"], entry["start"]["offset"], entry["fingerprint"]))
        return {
            "scanner_version": report["version"],
            "ruleset_sha256": ruleset_sha256,
            **({"files_scanned": scanned} if self.profile else {}),
        }, findings

    def scan(self):
        provenance = GitRepository(self.target, env=self.env).provenance()
        scanner, findings = self.scan_files()
        return {
            "schema_version": 2,
            "provenance": {**provenance, **scanner},
            "findings": findings,
        }
