import json
import re
import shutil
import subprocess
from pathlib import Path

from .context import MAX_SOURCE_BYTES
from .rescan import FindingRescan, SCAN_ERRORS, new_findings, projected_ranges
from .scanner import finding_fingerprint


RUFF_VERSION = "0.17.7"
RUFF_CONFIG = (
    "--isolated", "--select", "F401", "--ignore-noqa", "--target-version", "py311",
    "--no-preview", "--no-fix", "--no-cache", "--no-respect-gitignore",
)
SUPPRESSION = re.compile(
    r"#\s*(?:noqa|flake8\s*:\s*noqa|ruff\s*:\s*(?:noqa|ignore|file-ignore))\b", re.IGNORECASE,
)


class RuffRescan:
    """Verify an imported F401 against a fixed, single-file Ruff profile."""

    def __init__(self, env):
        self.env = {key: value for key, value in env.items() if not key.startswith("RUFF_")}

    @staticmethod
    def recipe(finding, path):
        if not finding or finding["analyzer"].casefold() != "ruff" or finding["rule_id"] != "F401":
            raise ValueError("Ruff verification requires an imported Ruff F401 finding.")
        if Path(path).suffix not in {".py", ".pyi"}:
            raise ValueError("Ruff verification requires a Python source or stub file.")
        return {
            "schema_version": 1,
            "analyzer": "ruff",
            "version": RUFF_VERSION,
            "configuration": list(RUFF_CONFIG),
            "scope": {"kind": "file", "path": path},
        }

    def _executable(self):
        executable = shutil.which("ruff", path=self.env.get("PATH"))
        if executable is None:
            raise ValueError(f"Ruff {RUFF_VERSION} is required. Install it with python -m pip install ruff=={RUFF_VERSION}.")
        executable = str(Path(executable).absolute())
        version = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, env=self.env, stdin=subprocess.DEVNULL,
            timeout=30, check=False,
        )
        if version.returncode:
            raise ValueError(version.stderr.strip() or "Could not determine the Ruff version.")
        installed = version.stdout.strip()
        if installed != f"ruff {RUFF_VERSION}":
            raise ValueError(f"Expected Ruff {RUFF_VERSION} for verification, found {installed or 'no version'}.")
        return executable

    def _scan(self, executable, checkout, path):
        checkout = checkout.resolve()
        source = checkout / path
        if source.resolve() != source or not source.is_file():
            raise ValueError("Ruff verification requires a regular file inside the disposable checkout.")
        with source.open("rb") as stream:
            raw = stream.read(MAX_SOURCE_BYTES + 1)
        if len(raw) > MAX_SOURCE_BYTES:
            raise ValueError("Ruff verification source exceeds the 1 MiB limit.")
        result = subprocess.run(
            [executable, "check", *RUFF_CONFIG, "--output-format", "json", f"--stdin-filename={path}", "-"],
            cwd=checkout, env=self.env, input=raw, capture_output=True, timeout=60, check=False,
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
            rule = item["code"]
            findings.append({
                "path": path, "rule_id": rule, "start": start, "end": end, "message": item["message"],
                "fingerprint": finding_fingerprint(rule, path, start, end),
            })
        return findings

    def run(self, base, patched, finding, path, patch):
        evidence = {
            "imported_analyzer": finding["analyzer"],
            "suppression_added": any(
                line.startswith("+") and SUPPRESSION.search(line[1:]) for line in patch.splitlines()
            ),
        }
        try:
            imported_version = finding.get("analyzer_version")
            if imported_version is not None and imported_version != RUFF_VERSION:
                raise ValueError(f"Imported Ruff version {imported_version} differs from the pinned {RUFF_VERSION}.")
            executable = self._executable()
        except SCAN_ERRORS as error:
            return {**evidence, "status": "failed", "diagnostic": str(error)}

        before_findings = after_findings = None
        original = None
        try:
            before_findings = self._scan(executable, base, path)
            matches = [
                item for item in before_findings
                if item["rule_id"] == finding["rule_id"]
                and item["start"]["line"] == finding["start_line"]
                and item["end"]["line"] == finding["end_line"]
                and item["message"] == finding["description"]
            ]
            if len(matches) > 1:
                before = {"status": "unknown", "diagnostic": "The imported range matches multiple Ruff findings."}
            else:
                original = matches[0] if matches else None
                before = FindingRescan.finding_outcome(matches)
        except SCAN_ERRORS as error:
            before = {"status": "failed", "diagnostic": str(error)}

        if patched is None:
            after = {"status": "skipped", "reason": "Patch application failed."}
        else:
            try:
                after_findings = self._scan(executable, patched, path)
                if original is None:
                    after = {"status": "unknown", "reason": "The original finding was not confirmed on the base."}
                else:
                    ranges = list(projected_ranges(original["start"]["line"], original["end"]["line"], patch))
                    after = FindingRescan.finding_outcome([
                        item for item in after_findings
                        if item["rule_id"] == original["rule_id"] and item["message"] == original["message"]
                        and any(item["start"]["line"] <= end and item["end"]["line"] >= start for start, end in ranges)
                    ])
            except SCAN_ERRORS as error:
                after = {"status": "failed", "diagnostic": str(error)}

        return {
            **evidence,
            "status": "failed" if "failed" in {before["status"], after["status"]} else "completed",
            "base": before, "patched": after,
            "new_findings": (
                new_findings(before_findings, after_findings, path, patch)
                if before_findings is not None and after_findings is not None else None
            ),
        }
