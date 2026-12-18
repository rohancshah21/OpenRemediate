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
