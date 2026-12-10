import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from openremediate.cli import main


FIXTURE = Path(__file__).with_name("fixtures") / "greeting.js"
DIFF = (
    "--- a/greeting.js\n+++ b/greeting.js\n@@ -1 +1 @@\n"
    "-export const greeting = 'hello';\n"
    "+export const greeting = 'Welcome!';\n"
)


def invoke(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with patch.object(sys, "argv", ["openremediate", *args]), redirect_stdout(stdout), redirect_stderr(stderr):
        code = main()
    return code, stdout.getvalue(), stderr.getvalue()


class ProposalTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        repo = Path(folder.name)
        self.source = repo / "greeting.js"
        self.source.write_bytes(FIXTURE.read_bytes())
        for args in (
            ("init", "-q"),
            ("add", "greeting.js"),
            ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"),
        ):
            subprocess.run(["git", *args], cwd=repo, check=True)
        code, output, error = invoke(
            "context", str(repo), "--file", "greeting.js",
            "--start-line", "1", "--end-line", "1",
            "--description", "Change the default greeting to Welcome!",
        )
        self.assertEqual(code, 0, error)
        self.context = repo / "context.json"
        self.context.write_text(output)
        self.record = json.loads(output)

    def propose(self, response_text):
        body = json.dumps({"done": True, "message": {"content": response_text}}).encode()
        response = Mock(status=200, read=io.BytesIO(body).read)
        with patch("openremediate.proposal.HTTPConnection") as provider:
            client = provider.return_value
            client.getresponse.return_value = response
            result = invoke("propose", str(self.context), "--provider", "ollama", "--model", "fixture-model")
        provider.assert_called_once_with("127.0.0.1", 11434, timeout=180)
        method, endpoint, payload, _ = client.request.call_args.args
        self.assertEqual((method, endpoint), ("POST", "/api/chat"))
        request = json.loads(payload)
        self.assertEqual(request["model"], "fixture-model")
        self.assertFalse(request["stream"])
        sent = json.loads(request["messages"][1]["content"])
        self.assertEqual(sent["path"], "greeting.js")
        self.assertEqual(sent["excerpts"], self.record["excerpts"])
        return result

    def test_proposal_is_reviewable_and_leaves_source_untouched(self):
        code, output, error = self.propose(json.dumps({
            "rationale": "Update the default greeting.", "diff": DIFF, "manual_review": None,
        }))
        self.assertEqual(code, 0, error)
        result = json.loads(output)
        self.assertEqual(result["base_commit"], self.record["revision"])
        self.assertEqual((result["provider"], result["model"]), ("ollama", "fixture-model"))
        self.assertEqual(result["diff"], DIFF)
        self.assertIsNone(result["manual_review"])
        self.assertEqual(self.source.read_bytes(), FIXTURE.read_bytes())

    def test_scanner_metadata_is_saved_in_proposal(self):
        metadata = {
            "rule_id": "example-rule", "path": "greeting.js", "fingerprint": "a" * 64,
            "scan_root": ".", "provenance": {
                "commit_sha": self.record["revision"], "working_tree": "clean",
                "scanner_version": "1.187.0", "ruleset_sha256": "b" * 64,
            },
        }
        self.record["finding"]["origin"] = "scanner"
        self.record["scan_finding"] = metadata
        self.context.write_text(json.dumps(self.record))
        code, output, error = self.propose(json.dumps({
            "rationale": "Update the greeting.", "manual_review": None,
            "replacement": {"start_line": 1, "end_line": 1, "lines": ["export const greeting = 'Welcome!';"]},
        }))
        self.assertEqual(code, 0, error)
        proposal = json.loads(output)
        self.assertEqual(proposal["finding_origin"], "scanner")
        self.assertEqual(proposal["scan_finding"], metadata)
        self.assertTrue(proposal["diff"].endswith("\n"))
        self.assertIn("+export const greeting = 'Welcome!';", proposal["diff"])

    def test_scanner_replacement_cannot_edit_outside_excerpt(self):
        self.record["finding"]["origin"] = "scanner"
        self.context.write_text(json.dumps(self.record))
        code, output, error = self.propose(json.dumps({
            "rationale": "Update another line.", "manual_review": None,
            "replacement": {"start_line": 2, "end_line": 2, "lines": ["replacement"]},
        }))
        self.assertEqual((code, output), (2, ""))
        self.assertIn("supplied excerpt", error)

    def test_manual_review(self):
        code, output, error = self.propose(json.dumps({
            "rationale": "More context is needed.", "diff": None, "manual_review": "Confirm the expected greeting.",
        }))
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(output)["manual_review"], "Confirm the expected greeting.")

    def test_malformed_and_out_of_scope_responses(self):
        for response, expected in (
            ("not JSON", "Malformed Ollama response"),
            ('{"rationale":"Missing fields"}', "Provider must return"),
            (json.dumps({
                "rationale": "Change another file.",
                "diff": DIFF.replace("greeting.js", "another.js"), "manual_review": None,
            }), "Diff headers"),
            (json.dumps({
                "rationale": "Append a second patch.",
                "diff": DIFF + DIFF.replace("greeting.js", "another.js"), "manual_review": None,
            }), "Unexpected diff content"),
            (json.dumps({
                "rationale": "Edit beyond the excerpt.",
                "diff": DIFF.replace("@@ -1 +1 @@", "@@ -2 +2 @@"), "manual_review": None,
            }), "supplied excerpt"),
        ):
            with self.subTest(response=response):
                code, output, error = self.propose(response)
                self.assertEqual((code, output), (2, ""))
                self.assertIn(expected, error)
