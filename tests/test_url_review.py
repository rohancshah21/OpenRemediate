import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cli_support import init_fixture, invoke

from openremediate.findings.documented import OPTION_FIELDS
from openremediate.repair.proposal import ResponseLimitError
from openremediate.repository import GitRepository
from openremediate.workflows.remote import PublicGitSource, PublicScan


class URLReviewTest(unittest.TestCase):
    url = "https://example.org/library.git"

    def review(self, files, answer, *args):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, source in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source)
            sha = init_fixture(root, ".")
            with (
                patch.object(PublicGitSource, "fetch", return_value=(GitRepository(root), sha)),
                patch.object(PublicScan, "scan_checkout", side_effect=AssertionError),
                patch("openremediate.findings.review.OllamaProvider.require_local_model"),
                patch("openremediate.findings.review.OllamaProvider.request_structured", side_effect=answer),
            ):
                code, output, error = invoke("review", self.url, *args)
        self.assertEqual(code, 0, error)
        report = json.loads(output)
        self.assertEqual(report["source"], {"url": self.url, "ref": "HEAD"})
        self.assertEqual(report["review"]["revision"], sha)
        self.assertEqual(report["provenance"]["commit_sha"], sha)
        return report["review"]

    def test_spreads_budget_across_distributed_code_and_retries_one_long_response(self):
        files = {f"docs_src/chapter{i}/lesson.py": "def lesson(): return 1" for i in range(260)}
        files["pyproject.toml"] = '[project]\nname = "library"'
        files.update({f"library/part{i}.py": "def example(x): return x + 1" for i in range(12)})
        calls = []

        def answer(payload, instructions, fields, **kwargs):
            calls.append(instructions)
            if len(calls) == 1:
                raise ResponseLimitError("overlong")
            return {key: "abstain" for key in fields}

        review = self.review(files, answer)
        self.assertEqual(review["model"], "qwen2.5-coder:7b")
        self.assertNotEqual(calls[0], calls[1])
        self.assertEqual(review["coverage"]["production_files"], 12)
        self.assertGreaterEqual(review["coverage"]["production_files_seen"], 10)
        self.assertTrue(all(item["path"].startswith("library/") for item in review["reviewed_modules"]))

    def test_indexes_beyond_twelve_and_accounts_for_missing_answers(self):
        files = {f"src/library/m{i}.py": "def f(x): return x" for i in range(20)}
        files["src/library/__init__.py"] = ""
        review = self.review(files, lambda *args, **kwargs: {})
        checks = review["behavior_checks"]
        self.assertEqual(len({c["path"] for c in checks}), 20)
        self.assertEqual(len({c["id"] for c in checks}), 20)
        self.assertEqual({c["status"] for c in checks}, {"unanswered"})
        self.assertFalse(review["findings"])

    def test_preserves_three_citations_for_documented_option(self):
        code = """parser.add_argument('--width', help='Use --width=wide for 80 columns.')
def columns(width):
    \"\"\"Wide uses 80 columns, narrow uses 40.\"\"\"
    return 40
width = columns(opts.width)
"""
        def answer(payload, instructions, fields, **kwargs):
            if fields == OPTION_FIELDS:
                return {"verdict": "bug", "expected": "80"}
            return {key: "abstain" for key in fields}

        report = self.review({"display.py": code}, answer, "--model", "custom")
        self.assertEqual(report["model"], "custom")
        finding, = report["findings"]
        candidate = finding["sources"][0]["candidate"]
        self.assertEqual([item["start_line"] for item in candidate["citations"]], [4, 1, 5])

    def test_public_review_compares_a_pinned_parameter_row(self):
        files = {
            "api.py": "def twice(x):\n    return x * 2",
            "tests/test_api.py": """from api import twice
import pytest
@pytest.mark.parametrize("arg,expected", [(1, 2), (2, 5)])
def test_twice(arg, expected):
    assert twice(arg) == expected
""",
        }

        def answer(payload, instructions, fields, **kwargs):
            if "literal_result" in payload:
                self.assertEqual(payload["literal_result"]["actual"], "4")
                return {"line": 2, "trace": "2 * 2", "status": "known", "actual": "4"}
            return {key: None for key in fields}

        report = self.review(files, answer)
        self.assertEqual(report["behavior_evidence"]["static_results"], {"matched": 1, "discrepancy": 1})
        finding, = report["findings"]
        source = finding["sources"][0]["candidate"]
        self.assertEqual(source["basis"], "documented_behavior")
        self.assertEqual(source["citations"][1]["path"], "tests/test_api.py")
        self.assertIn("expected 5", source["explanation"])

    def test_rejects_revision_drift_before_model(self):
        with (patch.object(PublicGitSource, "fetch", return_value=(None, "1" * 40)),
              patch("openremediate.findings.review.OllamaProvider", side_effect=AssertionError)):
            code, _, error = invoke("review", self.url, "--revision", "0" * 40)
        self.assertEqual(code, 2)
        self.assertIn("pinned revision", error)

    def test_repetition_limit_is_distinct_from_other_server_failures(self):
        from openremediate.repair.proposal import OllamaProvider

        with patch("openremediate.repair.proposal.HTTPConnection") as client:
            response = client.return_value.getresponse.return_value
            response.status = 500
            response.read.return_value = b'{"error":"prediction aborted, token repeat limit reached"}'
            with self.assertRaises(ResponseLimitError):
                OllamaProvider("local")._post("/api/chat", {})
            response.read.return_value = b"internal server error"
            with self.assertRaisesRegex(ValueError, "HTTP 500"):
                OllamaProvider("local")._post("/api/chat", {})
