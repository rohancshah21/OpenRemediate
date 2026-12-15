import json
import re
import subprocess
from pathlib import Path

from .analyzer import TrustedAnalyzer
from .rescan import SCAN_ERRORS


RUFF_VERSION = "0.17.7"
RUFF_CONFIG = (
    "--isolated", "--select", "F401", "--ignore-noqa", "--target-version", "py311",
    "--no-preview", "--no-fix", "--no-cache", "--no-respect-gitignore",
)
SUPPRESSION = re.compile(
    r"#\s*(?:noqa|flake8\s*:\s*noqa|ruff\s*:\s*(?:noqa|ignore|file-ignore))\b", re.IGNORECASE,
)


class RuffRescan(TrustedAnalyzer):
    """Verify an imported F401 against a fixed, single-file Ruff profile."""

    name = "ruff"
    label = "Ruff"
    rule = "F401"
    version = RUFF_VERSION
    configuration = RUFF_CONFIG
    suppression = SUPPRESSION
    env_prefixes = ("RUFF_",)

    def matches_version(self, output):
        return output == f"ruff {self.version}"

    def _scan(self, executable, checkout, path):
        source, raw = self.source(checkout, path)
        result = subprocess.run(
            [executable, "check", *self.configuration, "--output-format", "json", f"--stdin-filename={path}", "-"],
            cwd=checkout.resolve(), env=self.env, input=raw, capture_output=True, timeout=60, check=False,
        )
        if result.returncode not in {0, 1}:
            diagnostic = result.stderr.decode("utf-8", errors="replace").strip()[-2000:]
            raise ValueError(diagnostic or f"Ruff exited with status {result.returncode}.")
        items = json.loads(result.stdout)
        if not isinstance(items, list) or bool(items) != (result.returncode == 1):
            raise ValueError("Ruff returned unexpected JSON or an inconsistent exit status.")
        findings = []
        for item in items:
            if Path(item["filename"]) != source:
                raise ValueError("Ruff reported a diagnostic outside the checked file.")
            start, end = (
                {"line": item[key]["row"], "col": item[key]["column"]}
                for key in ("location", "end_location")
            )
            findings.append(self.diagnostic(path, item["code"], item["message"], start, end))
        return findings

    def discover(self, checkout, tracked):
        paths = [path for path in tracked if Path(path).suffix in {".py", ".pyi"}]
        evidence = {"analyzer": self.name, "profile": "F401", "files_scanned": [], "skipped_scope": []}
        if not paths:
            return {**evidence, "status": "unsupported"}, []
        try:
            executable = self._executable()
        except SCAN_ERRORS as error:
            return {**evidence, "status": "unavailable", "diagnostic": str(error)}, []
        findings = []
        for path in paths:
            try:
                findings.extend(
                    {**item, "analyzer": self.name, "severity": "WARNING"}
                    for item in self._scan(executable, checkout, path)
                    if item["rule_id"] == self.rule
                )
                evidence["files_scanned"].append(path)
            except SCAN_ERRORS as error:
                evidence["skipped_scope"].append({"path": path, "reason": str(error)})
        status = "partial" if evidence["skipped_scope"] else "completed"
        return {**evidence, "status": status, "scanner_version": self.version}, findings
