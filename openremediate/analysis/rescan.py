import re
import subprocess
from collections import Counter
from pathlib import PurePosixPath

from openremediate.scope import relative_path
from .scanner import SemgrepScanner
from .source_profile import PUBLIC_PROFILE


HUNK = re.compile(r"^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@", re.MULTILINE)
NOSEM = re.compile(r"(?:#|//|/\*|<!--)\s*nosem(?:grep)?\b", re.IGNORECASE)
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


def finding_key(finding, start, end):
    return (
        finding["path"], finding["rule_id"], start, finding["start"]["col"], end, finding["end"]["col"],
    )


def new_findings(before, after, patches):
    """Match unchanged findings, including those shifted by insertions or deletions."""
    edits = {path: [(int(hunk[1]), int(hunk[2] or "1")) for hunk in HUNK.finditer(patch)]
             for path, patch in patches.items()}
    remaining = Counter()
    for item in before:
        start, end = item["start"]["line"], item["end"]["line"]
        path = item["path"]
        if path in patches:
            # A result touching rewritten lines cannot be assumed to be the same result.
            if any(count and old <= end and start < old + count for old, count in edits[path]):
                continue
            ranges = list(projected_ranges(start, end, patches[path]))
            if len(ranges) != 1:
                continue
            start, end = ranges[0]
        remaining[finding_key(item, start, end)] += 1

    added = []
    for item in after:
        key = finding_key(item, item["start"]["line"], item["end"]["line"])
        if remaining[key]:
            remaining[key] -= 1
        else:
            added.append({field: item[field] for field in ("path", "rule_id", "start", "end", "fingerprint")})
    return added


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
        profile = finding["provenance"].get("source_profile")
        if profile not in {None, PUBLIC_PROFILE}:
            raise ValueError("Recorded Semgrep profile is unavailable. Scan the Python checkout again with the current profile.")
        scanner = SemgrepScanner(target, env=self.env)
        evidence, findings = scanner.scan_files(
            expected=finding["provenance"], required_path=file, include_suppressed=True,
        )
        return findings, evidence.get("files_scanned")

    @staticmethod
    def finding_outcome(matches):
        return {
            "status": "present" if matches else "absent",
            "matches": [{"start": item["start"], "end": item["end"]} for item in matches],
        }

    def run(self, base, patched, finding, origin, path, revision, patches):
        if finding is None:
            reason = "Contributor-reported finding." if origin == "manual" else "Proposal has no scanner metadata."
            return {"status": "skipped", "reason": reason}

        suppression_added = any(
            line.startswith("+") and not line.startswith("+++ b/") and NOSEM.search(line[1:])
            for patch in patches.values() for line in patch.splitlines()
        )
        try:
            prefix, file = scan_scope(finding, path, revision)
            relative_patches = {PurePosixPath(name).relative_to(prefix).as_posix(): patch
                                for name, patch in patches.items()}
            if SemgrepScanner(base, env=self.env).version() != finding["provenance"]["scanner_version"]:
                raise ValueError("Installed Semgrep version differs from the original scan.")
        except SCAN_ERRORS as error:
            return {"status": "failed", "diagnostic": str(error), "suppression_added": suppression_added}

        original = None
        base_findings = patched_findings = base_files = patched_files = None
        try:
            base_findings, base_files = self._scan_checkout(base, prefix, file, finding)
            original = next((
                item for item in base_findings if item["fingerprint"] == finding["fingerprint"]
            ), None)
            before = self.finding_outcome([original] if original else [])
        except SCAN_ERRORS as error:
            before = {"status": "failed", "diagnostic": str(error)}

        if patched is None:
            after = {"status": "skipped", "reason": "Patch application failed."}
        else:
            try:
                patched_findings, patched_files = self._scan_checkout(patched, prefix, file, finding)
                if original is None:
                    after = {"status": "unknown", "reason": "The original finding was not confirmed on the base."}
                else:
                    ranges = list(projected_ranges(original["start"]["line"], original["end"]["line"], relative_patches.get(file, "")))
                    after = self.finding_outcome([
                        item for item in patched_findings
                        if item["path"] == file and item["rule_id"] == finding["rule_id"]
                        and any(item["start"]["line"] <= end and item["end"]["line"] >= start for start, end in ranges)
                    ])
            except SCAN_ERRORS as error:
                after = {"status": "failed", "diagnostic": str(error)}

        status = "failed" if "failed" in {before["status"], after["status"]} else "completed"
        return {
            "status": status,
            "base": before,
            "patched": after,
            "new_findings": (
                new_findings(base_findings, patched_findings, relative_patches)
                if base_findings is not None and patched_findings is not None and base_files == patched_files
                and (not base_files or relative_patches.keys() <= set(base_files)) else None
            ),
            "suppression_added": suppression_added,
            **({"source_profile": {
                "name": PUBLIC_PROFILE,
                **{key: finding["provenance"][key] for key in ("scanner_version", "ruleset_sha256")},
                "files_scanned": {"base": base_files, "patched": patched_files},
            }} if finding["provenance"].get("source_profile") == PUBLIC_PROFILE else {}),
        }
