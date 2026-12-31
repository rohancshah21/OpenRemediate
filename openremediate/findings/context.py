import json
import re
from pathlib import Path

from openremediate.repair.grounding import repair_hints
from openremediate.repository import GitRepository
from openremediate.scope import behavior_evidence_path, python_path

from .records import read_bounded
from .related import (
    MAX_RELATED_BYTES,
    MAX_RELATED_EXCERPTS,
    MAX_RELATED_LINES,
    CommittedRelatedContext,
    excerpt_lines,
    related_size,
)
from .sarif import SarifReport

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
MAX_EXCERPT_LINES = 40
PADDING = 3


def bounded_text(value, label, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{label} must contain 1 to {limit} characters.")
    return value


def behavior_observation(review):
    traces = review.get("assumptions")
    if not isinstance(traces, list) or len(traces) != 1:
        raise ValueError("Expected one behavior observation.")
    return bounded_text(traces[0], "Behavior observation", 300)


def blob_lines(repository, object_id):
    """Preserve trailing blank lines and distinguish binary blobs from empty files."""
    blob = repository.run("cat-file", "blob", object_id)
    if blob.returncode:
        raise repository.error(blob)
    if "\0" in blob.stdout:
        return None
    return blob.stdout.removesuffix("\n").split("\n") if blob.stdout else []


class ScanReport:
    """Load a versioned scanner report and resolve one fingerprint."""

    def __init__(self, record):
        if record["schema_version"] != 2:
            raise ValueError("Expected a scan report with schema_version 2.")
        self.record = record

    @classmethod
    def read(cls, path):
        raw = read_bounded(path, MAX_REPORT_BYTES, "Scan report exceeds the 8 MiB limit.")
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
        if analyzer != "semgrep":
            raise ValueError("The selected finding does not support source proposals.")
        selected = {
            "analyzer": analyzer,
            "start": finding["start"],
            "end": finding["end"],
            "origin": "scanner",
            "fingerprint": fingerprint,
            "rule_id": bounded_text(finding["rule_id"], "Rule ID", 512),
            "path": python_path(finding["path"]),
            "start_line": finding["start"]["line"],
            "end_line": finding["end"]["line"],
            "description": bounded_text(finding["message"], "Finding message", 4000),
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
        mode.add_argument("--review-report", type=Path, help="Saved local review report")
        parser.add_argument("--finding-index", type=int, help="Zero-based index in the review report")
        parser.add_argument("--result-id", help="SARIF result GUID or RUN:RESULT")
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
            "path": python_path(args.file),
            "start_line": args.start_line,
            "end_line": args.end_line,
            "description": bounded_text(args.description, "Description", 4000),
        }

    @staticmethod
    def _review_finding(path, index):
        raw = read_bounded(path, MAX_REPORT_BYTES, "Review report exceeds the 8 MiB limit.")
        report = json.loads(raw)
        return ContextBuilder.review_selection(report.get("review", report), index)

    @staticmethod
    def review_selection(report, index):
        if type(index) is not int or index < 0:
            raise ValueError("--review-report requires a zero-based --finding-index.")
        revision = report["revision"]
        if report["schema_version"] != 1 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision):
            raise ValueError("Expected a version 1 review at a pinned commit.")
        findings = report["findings"]
        if index >= len(findings):
            raise ValueError("Review finding index is out of range.")
        sources = findings[index]["sources"]
        if len(sources) != 1 or sources[0]["kind"] != "ollama":
            raise ValueError("Use the original scan report for a finding with scanner evidence.")
        candidate = sources[0]["candidate"]
        citations = candidate["citations"]
        if not isinstance(citations, list) or not 1 <= len(citations) <= 4:
            raise ValueError("Review finding must have up to four source citations.")
        locations = []
        documented = candidate.get("basis") == "documented_behavior"
        if documented and len(citations) < 2:
            raise ValueError("Documented behavior findings require implementation and behavior citations.")
        for position, citation in enumerate(citations):
            scope = behavior_evidence_path if position and documented else python_path
            file = scope(citation["path"]).as_posix()
            start, end = citation["start_line"], citation["end_line"]
            if type(start) is not int or type(end) is not int or not 1 <= start <= end or end - start >= 8:
                raise ValueError("Invalid review citation range.")
            locations.append({"path": file, "start_line": start, "end_line": end})
        model = bounded_text(sources[0]["model"], "Review model", 128)
        finding = {**locations[0], "origin": "ollama_review", "fingerprint": None, "rule_id": None,
                   "description": bounded_text(candidate["explanation"], "Review explanation", 4000)}
        evidence = {"model": model, "index": index, "citations": locations, "explanation": finding["description"]}
        if documented:
            evidence["basis"] = "documented_behavior"
        for field in ("title", "confidence", "assumptions"):
            if field in candidate:
                evidence[field] = candidate[field]
        if candidate.get("basis") == "behavior_trace":
            evidence["basis"] = "behavior_trace"
            title = bounded_text(candidate.get("title"), "Behavior title", 160)
            trace = behavior_observation(candidate)
            # Keep the full review in the evidence. Only condense verbose diagnoses
            # when the source-derived description saves at least half the text.
            brief = f"{title}. {trace} Preserve defaults and errors for invalid inputs."
            if len(brief) * 2 <= len(finding["description"]):
                finding["description"] = brief
        return revision, finding, evidence

    @staticmethod
    def _committed_lines(repository, revision, path):
        # Match a literal path and inspect the tree mode before reading any blob.
        entry = repository.output("--literal-pathspecs", "ls-tree", "-z", revision, "--", path)
        metadata = entry.partition("\t")[0]
        mode, _, object_id = metadata.split() if metadata else ("", "", "")
        if mode not in {"100644", "100755"}:
            raise ValueError(f"Source is missing or is not a regular file at {revision}: {path}")
        if int(repository.output("cat-file", "-s", object_id)) > MAX_SOURCE_BYTES:
            raise ValueError(f"Source exceeds the 1 MiB limit: {path}")
        lines = blob_lines(repository, object_id)
        if lines is None:
            raise ValueError(f"Source is not a text file: {path}")
        return lines

    def _intake(self, args, selection, root, prefix):
        review, index = getattr(args, "review_report", None), getattr(args, "finding_index", None)
        sarif = getattr(args, "sarif", None)
        if review is None and index is not None:
            raise ValueError("--finding-index requires --review-report.")
        if sarif is None and any(getattr(args, name, None) is not None for name in ("revision", "result_id")):
            raise ValueError("--revision and --result-id require --sarif.")
        metadata = {"scan_finding": None}
        if review is not None or sarif is not None:
            if any(value is not None for value in (args.fingerprint, args.start_line, args.end_line, args.description)):
                if review is not None:
                    raise ValueError("Review intake takes its source location and explanation from the selected candidate.")
                raise ValueError("Analyzer intake takes its source location and message from the selected result.")
            if review is not None:
                revision, finding, metadata["review_finding"] = self._review_finding(review, index)
                return revision, finding, finding["path"], metadata
            report = SarifReport.read(sarif, max_bytes=MAX_REPORT_BYTES)
            result = report.select(args.result_id, args.revision, root)
            path = python_path(result["path"]).as_posix()
            bounded_text(result["analyzer"], "Analyzer name", 80)
            bounded_text(result["rule_id"], "Rule ID", 512)
            bounded_text(result["description"], "Finding message", 4000)
            if result["analyzer_version"] is not None:
                bounded_text(result["analyzer_version"], "Analyzer version", 128)
            metadata["analyzer_finding"] = result
            return args.revision, {**result, "origin": "sarif", "fingerprint": None}, path, metadata
        if args.report is None:
            finding = self._manual_finding(args)
            return "HEAD", finding, finding["path"].as_posix(), metadata

        if any(value is not None for value in (args.start_line, args.end_line, args.description)):
            raise ValueError("Line range and description are only accepted with --file.")
        if selection is None:
            selection = ScanReport.read(args.report).select(args.fingerprint)
        provenance, finding = selection
        path = (prefix / finding["path"]).as_posix()
        keys = ("commit_sha", "working_tree", "scanner_version", "ruleset_sha256", "source_profile")
        metadata["scan_finding"] = {
            **{k: finding[k] for k in ("rule_id", "analyzer", "start", "end")},
            "path": path, "fingerprint": finding["fingerprint"], "scan_root": prefix.as_posix(),
            "provenance": {k: provenance[k] for k in keys if k in provenance},
        }
        finding = {k: v for k, v in finding.items() if k not in {"analyzer", "start", "end"}}
        return provenance["commit_sha"], finding, path, metadata

    def build(self, args, *, selection=None, include_related=True):
        try:
            root = GitRepository(self.target, env=self.env).root()
        except ValueError as error:
            raise ValueError(f"Expected a local Git checkout: {error}") from error
        repository = GitRepository(root, env=self.env)

        revision, finding, path, metadata = self._intake(args, selection, root, self.target.relative_to(root))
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
        related = []
        if include_related:
            related = CommittedRelatedContext(repository, revision).build(path, lines, start, end)
        if review := metadata.get("review_finding"):
            related = self._include_citations(repository, revision, review["citations"][1:], related)
        hints = repair_hints(lines, start, end)
        return {
            **({"repair_hints": hints} if hints else {}),
            "schema_version": 1,
            "revision": revision,
            "finding": {**finding, "path": path},
            **metadata,
            "excerpts": excerpt_lines(lines, first, last),
            "excerpt_truncated": last < min(len(lines), end + PADDING),
            "related_excerpts": related,
        }

    def _include_citations(self, repository, revision, citations, related):
        """Give secondary citations priority within the shared excerpt budget."""
        cited = []
        for citation in citations:
            file, low, high = (citation[key] for key in ("path", "start_line", "end_line"))
            source = self._committed_lines(repository, revision, file)
            if high > len(source):
                raise ValueError(f"Review citation ends beyond committed source: {file}")
            cited.append({**citation, "relationship": "citation", "truncated": False,
                          "excerpts": excerpt_lines(source, low, high)})
        combined = []
        for block in [*cited, *related]:
            candidate = [*combined, block]
            if (len(candidate) <= MAX_RELATED_EXCERPTS
                    and sum(len(item["excerpts"]) for item in candidate) <= MAX_RELATED_LINES
                    and related_size(candidate) <= MAX_RELATED_BYTES):
                combined.append(block)
        return combined
