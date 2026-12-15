import json
import re
import subprocess
from pathlib import Path

from .analyzer import TrustedAnalyzer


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
