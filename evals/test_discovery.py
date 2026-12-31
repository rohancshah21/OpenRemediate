import unittest

from discovery import score


class DiscoveryScoreTest(unittest.TestCase):
    def test_location_and_claim_are_both_required(self):
        case = {"kind": "defect", "primary": "client.py", "line": 12, "concepts": ["certificate"]}
        span = {"path": "client.py", "start_line": 10, "end_line": 12}
        candidate = {"title": "Timeout", "explanation": "Slow request", "citations": [span]}
        report = {"status": "completed", "reviewed_modules": [],
                  "findings": [{"sources": [{"kind": "ollama", "candidate": candidate}]}]}
        self.assertEqual(score(case, report)["status"], "unreviewed")
        report["reviewed_modules"].append(span)
        self.assertEqual(score(case, report)["status"], "missed")
        candidate["explanation"] = "The certificate check is disabled"
        self.assertEqual(score(case, report)["status"], "found")
        self.assertEqual(score({"kind": "clean"}, report)["status"], "flagged_clean")
        report["status"] = "partial"
        self.assertEqual(score(case, report)["status"], "incomplete")


class ContextBudgetTest(unittest.TestCase):
    def test_function_crossing_chunk_boundary_stays_with_import(self):
        from openremediate.findings.review import MAX_CHUNK_BYTES, ReviewSource

        lines = ["import ssl", *["# padding"] * 95, "def sample():", *["    pass"] * 9]
        chunks = list(ReviewSource.chunks("client.py", lines, structured=True))
        function = next(chunk for chunk in chunks if chunk.start == 97)
        self.assertEqual(function.end, 106)
        self.assertEqual(function.payload["module_imports"][0]["line"], 1)
        self.assertTrue(all(chunk.cost <= MAX_CHUNK_BYTES for chunk in chunks))


class EvidenceCheckTest(unittest.TestCase):
    def test_checker_sees_bounded_surrounding_source_and_preserves_candidate(self):
        from unittest.mock import Mock, patch
        from openremediate.findings.evidence import check_evidence

        candidate = {
            "title": "Unescaped message", "explanation": "Output is not escaped", "assumptions": [],
            "citations": [{"path": "client.py", "start_line": 10, "end_line": 10}],
        }
        source = {"kind": "ollama", "candidate": candidate}
        report = {"revision": "pinned", "findings": [{"sources": [
            {"kind": "scanner"}, source,
        ]}]}
        provider = Mock()
        provider.request_structured.return_value = {
            "reason": "Line 11 escapes the output.",
            "premises": [{"claim": "The output is unescaped.", "status": "refuted", "references": [
                {"path": "client.py", "line": 11, "quote": "html.escape(message)"},
            ]}],
        }
        with patch("openremediate.findings.context.ContextBuilder._committed_lines",
                   return_value=["# line"] * 10 + ["output = html.escape(message)"]) as committed:
            checked = check_evidence(report, "repo", provider)
        committed.assert_called_once_with("repo", "pinned", "client.py")
        sent = provider.request_structured.call_args.args[0]
        self.assertEqual(sent["source"][0]["excerpts"][-1]["line"], 11)
        self.assertEqual(checked["findings"][0]["sources"][1]["evidence_check"]["verdict"], "contradicted")
        self.assertNotIn("evidence_check", source)
        self.assertEqual(checked["findings"][0]["sources"][0], {"kind": "scanner"})
        provider.request_structured.return_value["premises"][0]["references"][0]["quote"] = "never sent"
        with patch("openremediate.findings.context.ContextBuilder._committed_lines", return_value=["# line"] * 11):
            rejected = check_evidence(report, "repo", provider)
        self.assertEqual(rejected["findings"][0]["sources"][1]["evidence_check"]["verdict"], "not_checked")
