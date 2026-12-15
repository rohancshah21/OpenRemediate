import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from .context import MAX_SOURCE_BYTES, relative_path
from .rescan import FindingRescan, SCAN_ERRORS, new_findings, projected_ranges
from .scanner import finding_fingerprint


class TrustedAnalyzer(ABC):
    """Run a built-in analyzer profile and compare its normalized diagnostics."""

    requires_behavior_check = False
    env_prefixes = ()

    def __init__(self, env):
        self.env = {key: value for key, value in env.items() if not key.startswith(self.env_prefixes)}

    @classmethod
    def recipe(cls, finding, path):
        if not finding or finding["analyzer"].casefold() != cls.name or finding["rule_id"] != cls.rule:
            raise ValueError(f"{cls.label} verification requires an imported {cls.label} {cls.rule} finding.")
        if Path(path).suffix not in {".py", ".pyi"}:
            raise ValueError(f"{cls.label} verification requires a Python source or stub file.")
        return {
            "schema_version": 1,
            "analyzer": cls.name,
            "version": cls.version,
            "configuration": list(cls.configuration),
            "scope": {"kind": "file", "path": path},
        }

    @abstractmethod
    def matches_version(self, output):
        """Check the version command output against the pinned version."""

    def _executable(self):
        executable = shutil.which(self.name, path=self.env.get("PATH"))
        if executable is None:
            raise ValueError(
                f"{self.label} {self.version} is required. "
                f"Install it with python -m pip install {self.name}=={self.version}."
            )
        executable = str(Path(executable).absolute())
        version = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, env=self.env, stdin=subprocess.DEVNULL,
            timeout=30, check=False,
        )
        if version.returncode:
            raise ValueError(version.stderr.strip() or f"Could not determine the {self.label} version.")
        installed = version.stdout.strip()
        if not self.matches_version(installed):
            raise ValueError(
                f"Expected {self.label} {self.version} for verification, found {installed or 'no version'}."
            )
        return executable

    @staticmethod
    def source(checkout, path):
        source = checkout.resolve() / relative_path(path)
        if source.resolve() != source or not source.is_file():
            raise ValueError("Analyzer verification requires a regular file inside the disposable checkout.")
        with source.open("rb") as stream:
            raw = stream.read(MAX_SOURCE_BYTES + 1)
        if len(raw) > MAX_SOURCE_BYTES:
            raise ValueError("Analyzer verification source exceeds the 1 MiB limit.")
        return source, raw

    @staticmethod
    def diagnostic(path, rule, message, start, end):
        return {
            "path": path, "rule_id": rule, "message": message, "start": start, "end": end,
            "fingerprint": finding_fingerprint(rule, path, start, end),
        }

    @abstractmethod
    def _scan(self, executable, checkout, path):
        """Return normalized diagnostics from the selected file."""

    def run(self, base, patched, finding, path, patch):
        evidence = {
            "requires_behavior_check": self.requires_behavior_check,
            "analyzer_label": self.label,
            "imported_analyzer": finding["analyzer"],
            "suppression_added": any(
                line.startswith("+") and self.suppression.search(line[1:]) for line in patch.splitlines()
            ),
        }
        try:
            imported_version = finding.get("analyzer_version")
            if imported_version is not None and imported_version != self.version:
                raise ValueError(f"Imported {self.label} version {imported_version} differs from the pinned {self.version}.")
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
                before = {"status": "unknown", "diagnostic": f"The imported range matches multiple {self.label} findings."}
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
