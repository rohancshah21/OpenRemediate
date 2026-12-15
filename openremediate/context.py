import hashlib
import json
import re
from pathlib import Path, PurePosixPath

from .mypy_report import MypyReport
from .repository import GitRepository
from .sarif import SarifReport


MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
MAX_EXCERPT_LINES = 40
MAX_LINE_CHARS = 300
PADDING = 3


def relative_path(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Expected a relative file path of at most 4096 characters.")
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or ".." in path.parts or "\\" in value or "\0" in value:
        raise ValueError("Source path must be relative and stay inside the checkout.")
    return path


def bounded_text(value, label, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{label} must contain 1 to {limit} characters.")
    return value


class ScanReport:
    """Load a versioned scanner report and resolve one fingerprint."""

    def __init__(self, record):
        if record["schema_version"] != 2:
            raise ValueError("Expected a scan report with schema_version 2.")
        self.record = record

    @classmethod
    def read(cls, path):
        with path.open("rb") as report_file:
            raw = report_file.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise ValueError("Scan report exceeds the 8 MiB limit.")
        return cls(json.loads(raw))

    def select(self, fingerprint):
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint or ""):
            raise ValueError("--report requires a SHA-256 finding --fingerprint.")
        provenance = self.record["provenance"]
        revision = provenance["commit_sha"]
        if revision is None:
            raise ValueError("Scan report has no recorded Git commit SHA.")
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision):
            raise ValueError("Expected a full Git commit SHA in scan provenance.")
        matches = [entry for entry in self.record["findings"] if entry["fingerprint"] == fingerprint]
        if len(matches) != 1:
            raise ValueError("Expected exactly one finding matching the fingerprint in the scan report.")
        finding = matches[0]
        analyzer = finding.get("analyzer", "semgrep")
        if analyzer not in {"semgrep", "ruff"}:
            raise ValueError("The selected finding does not support source proposals.")
        selected = {
            "analyzer": analyzer,
            "start": finding["start"],
            "end": finding["end"],
            "origin": "scanner",
            "fingerprint": fingerprint,
            "rule_id": bounded_text(finding["rule_id"], "Rule ID", 512),
            "path": relative_path(finding["path"]),
            "start_line": finding["start"]["line"],
            "end_line": finding["end"]["line"],
            "description": bounded_text(finding["message"], "Finding message", 4000),
        }
        if analyzer == "ruff":
            selected["analyzer_finding"] = {
                "analyzer": analyzer, "analyzer_version": self.record["ruff"]["scanner_version"],
                "result_id": fingerprint, "rule_id": selected["rule_id"], "path": selected["path"].as_posix(),
                "start_line": selected["start_line"], "end_line": selected["end_line"],
                "description": selected["description"], "commit_sha": revision,
                "report_sha256": hashlib.sha256(json.dumps(self.record, sort_keys=True).encode()).hexdigest(),
            }
        return provenance, selected



class ContextBuilder:
    """Resolve scanner and contributor findings against committed source."""

    def __init__(self, target, *, env=None):
        self.target = target
        self.env = env

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("path", type=Path, help="Checkout or original scan directory")
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument("--report", type=Path, help="Existing v2 scan report")
        mode.add_argument("--file", help="Repository-relative file path")
        mode.add_argument("--sarif", type=Path, help="SARIF 2.1.0 analyzer report")
        mode.add_argument("--mypy-report", type=Path, help="mypy newline-delimited JSON report")
        parser.add_argument("--result-id", help="SARIF result GUID or RUN:RESULT, or a zero-based mypy diagnostic index")
        parser.add_argument("--revision", help="Full Git commit SHA scanned by the analyzer")
        parser.add_argument("--fingerprint", help="Finding fingerprint from the report")
        ContextBuilder.add_issue_arguments(parser)

    @staticmethod
    def add_issue_arguments(parser):
        parser.add_argument("--start-line", type=int)
        parser.add_argument("--end-line", type=int)
        parser.add_argument("--description", help="Description of the requested change")

    @staticmethod
    def _manual_finding(args):
        if args.fingerprint is not None:
            raise ValueError("--fingerprint requires --report.")
        return {
            "origin": "manual",
            "fingerprint": None,
            "rule_id": None,
            "path": relative_path(args.file),
            "start_line": args.start_line,
            "end_line": args.end_line,
            "description": bounded_text(args.description, "Description", 4000),
        }

    @staticmethod
    def _committed_lines(repository, revision, path):
        # Match a literal path and inspect the tree mode before reading any blob.
        entry = repository.run("--literal-pathspecs", "ls-tree", "-z", revision, "--", path)
        if entry.returncode:
            raise repository.error(entry)
        metadata, _, _ = entry.stdout.partition("\t")
        mode, _, object_id = (metadata.split() if metadata else ("", "", ""))
        if mode not in {"100644", "100755"}:
            raise ValueError(f"Source is missing or is not a regular file at {revision}: {path}")
        size = repository.run("cat-file", "-s", object_id)
        if size.returncode:
            raise repository.error(size)
        if int(size.stdout) > MAX_SOURCE_BYTES:
            raise ValueError(f"Source exceeds the 1 MiB limit: {path}")
        blob = repository.run("cat-file", "blob", object_id)
        if blob.returncode:
            raise repository.error(blob)
        if "\0" in blob.stdout:
            raise ValueError(f"Source is not a text file: {path}")
        return blob.stdout.removesuffix("\n").split("\n") if blob.stdout else []

    def build(self, args, *, selection=None):
        try:
            root = GitRepository(self.target, env=self.env).root()
        except ValueError as error:
            raise ValueError(f"Expected a local Git checkout: {error}") from error
        repository = GitRepository(root, env=self.env)
        scan_prefix = self.target.relative_to(root)

        scan_finding = analyzer_finding = None
        sarif = getattr(args, "sarif", None)
        mypy = getattr(args, "mypy_report", None)
        imported_report = sarif if sarif is not None else mypy
        if imported_report is None and any(getattr(args, name, None) is not None for name in ("revision", "result_id")):
            raise ValueError("--revision and --result-id require --sarif or --mypy-report.")
        if imported_report is not None:
            if any(value is not None for value in (args.fingerprint, args.start_line, args.end_line, args.description)):
                raise ValueError("Analyzer intake takes its source location and message from the selected result.")
            revision = args.revision
            reader = SarifReport if sarif is not None else MypyReport
            analyzer_finding = reader.read(imported_report, max_bytes=MAX_REPORT_BYTES).select(
                args.result_id, revision, root,
            )
            path = relative_path(analyzer_finding["path"]).as_posix()
            analyzer_finding["analyzer"] = bounded_text(analyzer_finding["analyzer"], "Analyzer name", 80)
            analyzer_finding["rule_id"] = bounded_text(analyzer_finding["rule_id"], "Rule ID", 512)
            analyzer_finding["description"] = bounded_text(analyzer_finding["description"], "Finding message", 4000)
            if analyzer_finding["analyzer_version"] is not None:
                bounded_text(analyzer_finding["analyzer_version"], "Analyzer version", 128)
            finding = {
                **analyzer_finding, "origin": "sarif" if sarif is not None else "analyzer", "fingerprint": None,
            }
        elif args.report is not None:
            if any(value is not None for value in (args.start_line, args.end_line, args.description)):
                raise ValueError("Line range and description are only accepted with --file.")
            if selection is None:
                selection = ScanReport.read(args.report).select(args.fingerprint)
            provenance, finding = selection
            revision = provenance["commit_sha"]
            path = (scan_prefix / finding["path"]).as_posix()
            if "analyzer_finding" in finding:
                finding = dict(finding)
                analyzer_finding = finding.pop("analyzer_finding")
                analyzer_finding = {**analyzer_finding, "path": path}
                finding["origin"] = "analyzer"
            else:
                scan_finding = {
                    "rule_id": finding["rule_id"],
                    "analyzer": finding["analyzer"],
                    "start": finding["start"],
                    "end": finding["end"],
                    "path": path,
                    "fingerprint": finding["fingerprint"],
                    "scan_root": scan_prefix.as_posix(),
                    "provenance": {
                        key: provenance[key]
                        for key in ("commit_sha", "working_tree", "scanner_version", "ruleset_sha256", "source_profile")
                        if key in provenance
                    },
                }
                finding = {key: value for key, value in finding.items() if key not in {"analyzer", "start", "end"}}
        else:
            revision, finding = "HEAD", self._manual_finding(args)
            path = finding["path"].as_posix()

        commit = repository.run("rev-parse", "--verify", f"{revision}^{{commit}}")
        if commit.returncode:
            raise ValueError(f"Cannot resolve Git commit {revision}.")
        if revision != "HEAD" and commit.stdout.strip() != revision:
            raise ValueError(f"Recorded revision is not a commit: {revision}")
        revision = commit.stdout.strip()

        start, end = finding["start_line"], finding["end_line"]
        if type(start) is not int or type(end) is not int or not 1 <= start <= end:
            raise ValueError("Expected a valid inclusive line range (1 <= start <= end).")
        lines = self._committed_lines(repository, revision, path)
        if end > len(lines):
            raise ValueError(f"Line range ends beyond committed source ({len(lines)} lines): {path}")

        first = max(1, start - PADDING)
        last = min(len(lines), end + PADDING, first + MAX_EXCERPT_LINES - 1)
        excerpt = [
            {"line": number, "text": line[:MAX_LINE_CHARS], "truncated": len(line) > MAX_LINE_CHARS}
            for number, line in enumerate(lines[first - 1:last], start=first)
        ]
        return {
            "schema_version": 1,
            "revision": revision,
            "finding": {**finding, "path": path},
            "scan_finding": scan_finding,
            **({"analyzer_finding": analyzer_finding} if analyzer_finding is not None else {}),
            "excerpts": excerpt,
            "excerpt_truncated": last < min(len(lines), end + PADDING),
        }
