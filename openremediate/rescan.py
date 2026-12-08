import re
import subprocess
from pathlib import PurePosixPath

from .context import relative_path
from .scanner import SemgrepScanner


HUNK = re.compile(r"^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@", re.MULTILINE)
SCAN_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired)


def projected_ranges(start, end, patch):
    """Map the original range through the actual Git diff, including replacements."""
    cursor, offset = start, 0
    for hunk in HUNK.finditer(patch):
        old, old_count, new, new_count = (
            int(group) if group is not None else 1 for group in hunk.groups()
        )
        boundary = old if old_count else old + 1
        if boundary > end:
            break
        if cursor < boundary:
            yield cursor + offset, boundary - 1 + offset
            cursor = boundary
        if old_count and cursor < old + old_count:
            if new_count:
                yield new, new + new_count - 1
            cursor = old + old_count
        offset += new_count - old_count
    if cursor <= end:
        yield cursor + offset, end + offset


def scan_scope(finding, path, revision):
    if finding["path"] != path or finding["provenance"]["commit_sha"] != revision:
        raise ValueError("Scan finding must match the proposal path and base commit.")
    scan_root = finding["scan_root"]
    prefix = PurePosixPath(".") if scan_root == "." else relative_path(scan_root)
    file = PurePosixPath(path).relative_to(prefix).as_posix()
    return prefix, file


class FindingRescan:
    """Compare scanner results across disposable checkouts."""

    def __init__(self, env):
        self.env = env

    def _scan_checkout(self, checkout, prefix, file, finding):
        target = (checkout / prefix).resolve()
        if not target.is_relative_to(checkout.resolve()):
            raise ValueError("Recorded scan directory is outside the disposable checkout.")
        scanner = SemgrepScanner(target, env=self.env)
        _, findings = scanner.scan_files(expected=finding["provenance"], required_path=file)
        return [
            item for item in findings if item["path"] == file and item["rule_id"] == finding["rule_id"]
        ]

    @staticmethod
    def _finding_outcome(matches):
        return {
            "status": "present" if matches else "absent",
            "matches": [{"start": item["start"], "end": item["end"]} for item in matches],
        }

    def run(self, base, patched, finding, origin, path, revision, patch):
        if finding is None:
            reason = "Contributor-reported finding." if origin == "manual" else "Proposal has no scanner metadata."
            return {"status": "skipped", "reason": reason}

        try:
            prefix, file = scan_scope(finding, path, revision)
            if SemgrepScanner(base, env=self.env).version() != finding["provenance"]["scanner_version"]:
                raise ValueError("Installed Semgrep version differs from the original scan.")
        except SCAN_ERRORS as error:
            return {"status": "failed", "diagnostic": str(error)}

        original = None
        try:
            candidates = self._scan_checkout(base, prefix, file, finding)
            original = next((item for item in candidates if item["fingerprint"] == finding["fingerprint"]), None)
            before = self._finding_outcome([original] if original else [])
        except SCAN_ERRORS as error:
            before = {"status": "failed", "diagnostic": str(error)}

        if patched is None:
            after = {"status": "skipped", "reason": "Patch application failed."}
        else:
            try:
                candidates = self._scan_checkout(patched, prefix, file, finding)
                if original is None:
                    after = {"status": "unknown", "reason": "The original finding was not confirmed on the base."}
                else:
                    ranges = list(projected_ranges(original["start"]["line"], original["end"]["line"], patch))
                    after = self._finding_outcome([
                        item for item in candidates
                        if any(item["start"]["line"] <= end and item["end"]["line"] >= start for start, end in ranges)
                    ])
            except SCAN_ERRORS as error:
                after = {"status": "failed", "diagnostic": str(error)}

        status = "failed" if "failed" in {before["status"], after["status"]} else "completed"
        return {"status": status, "base": before, "patched": after}
