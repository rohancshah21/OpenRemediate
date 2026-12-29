import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openremediate.findings.review import MAX_CHUNK_BYTES, ReviewSource

from test_proposal import invoke


FIXTURE = Path(__file__).with_name("fixtures") / "review_tenant"
FINGERPRINT = "a" * 64


def candidate(path="documents.py", start=7, *, fingerprint=None):
    return {
        "title": "Document tenant check uses the same tenant twice",
        "explanation": "The document service supplies the authenticated tenant for both sides of the policy check.",
        "assumptions": ["The document may belong to a different tenant."],
        "confidence": "high",
        "citations": [
            {"path": path, "start_line": start, "end_line": start},
            {"path": "policy.py", "start_line": 4, "end_line": 5},
        ],
        "scanner_fingerprint": fingerprint,
    }


class ReviewTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.checkout = self.root / "fixture"
        shutil.copytree(FIXTURE, self.checkout)
        self.git("init", "-q")
        self.git("add", "documents.py", "policy.py")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture")
        self.revision = self.git("rev-parse", "HEAD")
        self.scan = self.root / "scan.json"
        local = patch("openremediate.repair.proposal.OllamaProvider._post", return_value={"model_info": {"family": "fixture"}})
        self.ollama = local.start()
        self.addCleanup(local.stop)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.checkout, text=True).strip()

    def review(self, *args):
        code, output, error = invoke("review", str(self.checkout), "--model", "fixture-model", *args)
        return code, json.loads(output) if output else None, error

    def scan_report(self, *, revision=None):
        self.scan.write_text(json.dumps({
            "schema_version": 2,
            "provenance": {"commit_sha": revision or self.revision, "working_tree": "clean", "scan_root": "."},
            "findings": [{
                "fingerprint": FINGERPRINT, "rule_id": "fixture-tenant-check", "path": "documents.py",
                "message": "Suspicious tenant check.", "start": {"line": 7}, "end": {"line": 7},
            }],
        }))

    def test_review_reads_pinned_imports_and_merges_overlapping_sources(self):
        self.scan_report()
        (self.checkout / "documents.py").write_text("raise RuntimeError('working tree only')\n")
        status = self.git("status", "--porcelain")
        with patch("openremediate.findings.review.OllamaProvider.request_structured", return_value={
            "candidates": [candidate(fingerprint=FINGERPRINT)],
        }) as model:
            code, report, error = self.review("--report", str(self.scan))
        self.assertEqual(code, 0, error)
        self.assertEqual(self.git("status", "--porcelain"), status)
        self.assertEqual(report["revision"], self.revision)
        self.assertEqual(
            {(item["path"], item["batch"]) for item in report["reviewed_modules"]},
            {("documents.py", 1), ("policy.py", 1)},
        )
        self.assertEqual(report["skipped_modules"], [])
        finding, = report["findings"]
        self.assertEqual([source["kind"] for source in finding["sources"]], ["scanner", "ollama"])
        self.assertEqual(finding["sources"][0]["finding"]["fingerprint"], FINGERPRINT)
        self.assertEqual(finding["sources"][1]["matched_by"], "scanner_reference")
        evidence = finding["sources"][1]["candidate"]["citations"]
        self.assertIn("can_read_document(request_tenant, request_tenant)", evidence[0]["excerpts"][0]["text"])
        self.assertEqual(evidence[1]["excerpts"][1]["text"], "    return request_tenant == document_tenant")
        request = model.call_args.args[0]
        self.assertEqual([item["path"] for item in request["modules"]], ["documents.py", "policy.py"])
        self.assertEqual(request["scanner_findings"][0]["fingerprint"], FINGERPRINT)

    def test_review_merges_a_unique_location_overlap_without_a_model_reference(self):
        self.scan_report()
        with patch("openremediate.findings.review.OllamaProvider.request_structured", return_value={
            "candidates": [candidate()],
        }):
            code, report, error = self.review("--report", str(self.scan))
        self.assertEqual(code, 0, error)
        finding, = report["findings"]
        self.assertEqual(finding["sources"][1]["matched_by"], "location_overlap")

    def test_review_rejects_unsupplied_citations_and_mismatched_scan_revision(self):
        with patch("openremediate.findings.review.OllamaProvider.request_structured", return_value={
            "candidates": [candidate(path="elsewhere.py")],
        }) as model:
            code, report, _ = self.review()
            self.assertEqual((code, report["status"], report["findings"]), (2, "failed", []))
            self.assertIn("outside the supplied lines", report["failure"]["diagnostic"])
            self.assertEqual({item["reason"] for item in report["skipped_modules"]}, {"batch_failed"})
            model.reset_mock()
            self.scan_report(revision="0" * 40)
            code, _, error = self.review("--report", str(self.scan))
            self.assertEqual(code, 2)
            self.assertIn("reviewed revision", error)
            model.assert_not_called()

    def test_focused_review_covers_module_level_calls(self):
        path = self.checkout / "bootstrap.py"
        path.write_text("import ssl\n\ncontext = ssl._create_unverified_context()\n")
        self.git("add", path.name)
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Add module-level configuration")
        with patch("openremediate.findings.review.OllamaProvider.request_structured",
                   return_value={"candidates": []}) as model:
            code, report, error = self.review("--focused-context", "--max-modules", "1")
        self.assertEqual(code, 0, error)
        model.assert_called_once()
        chunk, = model.call_args.args[0]["modules"]
        self.assertEqual(chunk["path"], "bootstrap.py")
        self.assertEqual(chunk["excerpts"], "1: import ssl\n2: \n3: context = ssl._create_unverified_context()")
        self.assertEqual(report["reviewed_modules"][0]["end_line"], 3)

    def test_focused_review_reserves_a_request_for_uncovered_source(self):
        source = ReviewSource(None, "pinned")
        source.modules = {
            "anchor.py": ["def configure():", "    return client(verify=False)"],
            "long_file.py": [
                "def handle(data):",
                *["    data = transform(data)"] * 110,
                "    return data",
            ],
            "other.py": ["def run():", "    return work()"],
        }
        batches = list(source.focused_batches(3))
        self.assertEqual(len(batches), 3)
        self.assertIn("anchor.py", batches[0])
        self.assertIn("other.py", batches[1])
        chunk = batches[2]["long_file.py"]
        self.assertEqual(chunk.start, 1)
        self.assertGreater(chunk.end, 50)
        self.assertTrue(any(item["path"] == "long_file.py" and item["start_line"] == chunk.end + 1
                            for item in source.skipped))

    def test_bad_citation_preserves_other_candidates_and_later_batches(self):
        path = self.checkout / "later.py"
        path.write_text("# Source\n" * 125)
        self.git("add", path.name)
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Add a later batch")
        first = {"candidates": [candidate(path="outside.py"), candidate()]}
        with patch("openremediate.findings.review.OllamaProvider.request_structured",
                   side_effect=[first, {"candidates": []}]) as model:
            code, report, error = self.review()
        self.assertEqual(code, 0, error)
        self.assertEqual(model.call_count, 2)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["rejected_candidates"][0]["index"], 0)
        self.assertTrue(any(item["path"] == "later.py" and item["end_line"] == 125
                            for item in report["reviewed_modules"]))

    def test_visible_wide_citation_is_split_to_fit_the_evidence_format(self):
        from openremediate.findings.related import excerpt_lines
        from openremediate.findings.review import ReviewChunk, ReviewFindings

        item = candidate()
        item["citations"] = [{"path": "documents.py", "start_line": 1, "end_line": 15}]
        chunk = ReviewChunk("documents.py", excerpt_lines(["# Source"] * 15, 1, 15))
        validated = ReviewFindings.validate_candidate(item, {"documents.py": chunk})
        self.assertEqual([(entry["start_line"], entry["end_line"]) for entry in validated["citations"]],
                         [(1, 8), (9, 15)])

    def test_review_reports_modules_skipped_by_the_limit(self):
        with patch("openremediate.findings.review.OllamaProvider.request_structured", return_value={"candidates": []}):
            code, report, error = self.review("--max-modules", "1")
        self.assertEqual(code, 0, error)
        self.assertEqual([item["path"] for item in report["reviewed_modules"]], ["documents.py"])
        self.assertEqual(report["skipped_modules"], [{"path": "policy.py", "reason": "module_count_limit"}])

    def test_review_distinguishes_coverage_from_findings(self):
        with patch("openremediate.findings.review.OllamaProvider.request_structured",
                   return_value={"candidates": []}):
            code, report, error = self.review("--max-modules", "1")

        self.assertEqual(code, 0, error)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"], {"status": "incomplete", "paths_with_gaps": ["policy.py"]})

    def test_review_prioritizes_production_modules_over_earlier_support_paths(self):
        paths = ("docs/example.py", "examples/demo.py", "src/package/feature.py", "src/tests/test_feature.py")
        for path in paths:
            file = self.checkout / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("value = True\n")
        self.git("add", *paths)
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Add production and support modules")

        with patch("openremediate.findings.review.OllamaProvider.request_structured",
                   return_value={"candidates": []}):
            code, report, error = self.review("--max-modules", "1")

        self.assertEqual(code, 0, error)
        self.assertEqual([item["path"] for item in report["reviewed_modules"]], [paths[2]])
        self.assertTrue({paths[0], paths[1], paths[3]} <= {
            item["path"] for item in report["skipped_modules"] if item["reason"] == "module_count_limit"
        })

    def test_large_module_review_keeps_absolute_lines_and_deduplicates_overlap(self):
        path = "large.py"
        lines = ["# filler"] * 190
        lines[94] = "flag = False"
        (self.checkout / path).write_text("\n".join(lines) + "\n")
        self.git("add", path)
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Large source")

        def review_batch(request, *_):
            report = candidate(path=path, start=95)
            report["citations"] = report["citations"][:1]
            visible = {
                line["line"] for module in request["modules"] if module["path"] == path
                for line in module["excerpts"]
            }
            return {"candidates": [report] if 95 in visible else []}

        with patch("openremediate.findings.review.OllamaProvider.request_structured", side_effect=review_batch):
            code, report, error = self.review()
        self.assertEqual(code, 0, error)
        chunks = [item for item in report["reviewed_modules"] if item["path"] == path]
        self.assertGreater(len(chunks), 1)
        self.assertEqual(
            {line for chunk in chunks for line in range(chunk["start_line"], chunk["end_line"] + 1)},
            set(range(1, 191)),
        )
        self.assertEqual(sum(chunk["start_line"] <= 95 <= chunk["end_line"] for chunk in chunks), 2)
        self.assertNotIn(path, {entry["path"] for entry in report["skipped_modules"]})
        finding, = report["findings"]
        citation, = finding["sources"][0]["candidate"]["citations"]
        self.assertEqual((citation["start_line"], citation["excerpts"][0]["text"]), (95, "flag = False"))

    def test_wide_unicode_lines_respect_serialized_chunk_budget(self):
        chunks = list(ReviewSource.chunks("wide.py", ["# " + "🌿" * 350] * 15))
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(chunk.cost <= MAX_CHUNK_BYTES for chunk in chunks))
        self.assertTrue(all(line["truncated"] for chunk in chunks for line in chunk.excerpts))
        self.assertEqual({line["line"] for chunk in chunks for line in chunk.excerpts}, set(range(1, 16)))

    def test_focused_review_uses_source_based_flagging_criteria(self):
        with patch("openremediate.findings.review.OllamaProvider.request_structured",
                   return_value={"candidates": []}) as provider:
            code, report, error = self.review("--focused-context")
        self.assertEqual(code, 0, error)
        provider.assert_called_once()
        payload, prompt, _ = provider.call_args.args
        self.assertIn("Trace arguments at the call site", prompt)
        self.assertIn("HTML-escaped", prompt)
        self.assertEqual({module["path"] for module in payload["modules"]}, {"documents.py", "policy.py"})
        self.assertIn("Cite only the shortest decisive source lines", prompt)
        self.assertEqual(provider.call_args.kwargs, {"compact_json": True})
        for module in payload["modules"]:
            self.assertTrue(module["excerpts"].startswith("1: "))
        self.assertEqual(report["status"], "completed")

    def test_compact_prompt_preserves_numbering_and_truncation(self):
        from openremediate.findings.review import ReviewChunk

        chunk = ReviewChunk("fixture.py", [{"line": 8, "text": "    call()", "truncated": True}],
                            [{"line": 1, "text": "import example", "truncated": False}])
        self.assertEqual(chunk.prompt_payload(True), {
            "path": "fixture.py", "excerpts": "8:     call() [truncated]",
            "module_imports": "1: import example",
        })
        self.assertTrue(chunk.citation(8, 8)[0]["truncated"])

    def test_focused_review_keeps_helper_only_claim_as_question(self):
        helper_only = candidate()
        helper_only["citations"] = helper_only["citations"][1:]
        with patch("openremediate.findings.review.OllamaProvider.request_structured",
                   return_value={"candidates": [candidate(), helper_only]}):
            code, report, error = self.review("--focused-context")
        self.assertEqual(code, 0, error)
        finding, = report["findings"]
        self.assertEqual(finding["path"], "documents.py")
        question, = report["review_questions"]
        self.assertEqual(question["primary"], "documents.py")
        self.assertEqual(question["candidate"]["citations"][0]["path"], "policy.py")

    def test_cloud_alias_is_rejected_before_sending_source(self):
        self.ollama.return_value = {"remote_host": "https://ollama.com", "remote_model": "cloud"}
        code, report, _ = self.review()
        self.assertEqual((code, report["status"]), (2, "failed"))
        self.assertIn("locally installed", report["failure"]["diagnostic"])
        self.ollama.assert_called_once_with("/api/show", {"model": "fixture-model"})

    def test_review_batches_imported_implementation_with_its_caller_when_a_stub_exists(self):
        for name in ("m.py", "n.py", "o.py", "policy.pyi"):
            (self.checkout / name).write_text("def can_read_document(a: str, b: str) -> bool: ...\n")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Add stub")
        with patch("openremediate.findings.review.OllamaProvider.request_structured", return_value={"candidates": []}):
            code, report, error = self.review()
        self.assertEqual(code, 0, error)
        batches = {item["path"]: item["batch"] for item in report["reviewed_modules"]}
        self.assertEqual(batches["documents.py"], batches["policy.py"])
        self.assertIn("policy.pyi", batches)


class PackedFocusedReviewTest(unittest.TestCase):
    def test_packs_disjoint_units_without_claiming_gap_coverage(self):
        from openremediate.findings.review import ReviewChunk, packed_focused_batches

        def unit(path, line):
            return {path: ReviewChunk(path, [{"line": line, "text": "work()", "truncated": False}])}

        (batch, primaries), = list(packed_focused_batches([
            unit("first.py", 2), unit("first.py", 10), unit("second.py", 3),
        ]))
        self.assertEqual(primaries, {"first.py", "second.py"})
        self.assertEqual([item["start_line"] for item in batch["first.py"].locations()], [2, 10])
        with self.assertRaisesRegex(ValueError, "gap"):
            batch["first.py"].citation(2, 10)
