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
