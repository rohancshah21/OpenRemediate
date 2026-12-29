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


FIXTURE = Path(__file__).with_name("fixtures") / "greeting.py"
DIFF = (
    "--- a/greeting.py\n+++ b/greeting.py\n@@ -1 +1 @@\n"
    "-greeting = 'hello'\n"
    "+greeting = 'Welcome!'\n"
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
        self.source = repo / "greeting.py"
        self.source.write_bytes(FIXTURE.read_bytes())
        for args in (
            ("init", "-q"),
            ("add", "greeting.py"),
            ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"),
        ):
            subprocess.run(["git", *args], cwd=repo, check=True)
        code, output, error = invoke(
            "context", str(repo), "--file", "greeting.py",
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
        with patch("openremediate.repair.proposal.HTTPConnection") as provider:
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
        self.assertEqual(sent["path"], self.record["finding"]["path"])
        self.sent = sent
        return result

    def test_proposal_receives_related_python_context_from_the_pinned_commit(self):
        repo = self.source.parent
        target = "src/fixture/transport.py"
        caller = "src/fixture/client.py"
        helper = "src/fixture/policy.py"
        test = "tests/test_client.py"
        fixture = {
            target: (
                "import ssl\nfrom .policy import available\n\n"
                "def tls_context():\n    if available():\n        return ssl._create_unverified_context()\n"
            ) + ('    label = "' + "🐍" * 280 + '"\n') * 50,
            caller: "from fixture import transport as tls\n\ndef connect():\n    return tls.tls_context()\n",
            helper: "def available():\n    return True\n",
            test: "from fixture.client import connect\n\ndef test_connect():\n    assert connect() is not None\n",
        }
        for path, code in fixture.items():
            source = repo / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(code)

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()

        git("add", "--", *fixture)
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Python fixture")
        revision = git("rev-parse", "HEAD")
        (repo / caller).write_text("def connect():\n    return 'new commit'\n")
        git("add", caller)
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Change caller")
        (repo / helper).write_text("def available():\n    return False  # Working tree only\n")

        report = repo / "scan.json"
        report.write_text(json.dumps({
            "schema_version": 2,
            "provenance": {"commit_sha": revision, "working_tree": "clean"},
            "findings": [{
                "fingerprint": "a" * 64, "path": target,
                "rule_id": "fixture-tls", "message": "Use certificate verification.",
                "start": {"line": 6}, "end": {"line": 6},
            }],
        }))
        code, output, error = invoke(
            "context", str(repo), "--report", str(report), "--fingerprint", "a" * 64,
        )
        self.assertEqual(code, 0, error)
        self.record = json.loads(output)
        self.context.write_text(output)
        self.assertEqual(self.record["revision"], revision)
        related = {item["relationship"]: item for item in self.record["related_excerpts"]}
        self.assertEqual(
            {kind: block["path"] for kind, block in related.items()},
            {"enclosing": target, "caller": caller, "helper": helper, "test": test},
        )
        self.assertEqual(related["enclosing"]["start_line"], 4)
        self.assertTrue(related["enclosing"]["truncated"])
        self.assertEqual(related["caller"]["end_line"], 4)
        self.assertEqual(related["caller"]["excerpts"][-1]["text"], "    return tls.tls_context()")
        self.assertEqual(related["helper"]["excerpts"][-1]["text"], "    return True")

        code, output, error = self.propose(json.dumps({
            "rationale": "Require certificate verification.",
            "replacement": {"start_line": 6, "end_line": 6, "lines": ["        return ssl.create_default_context()"]},
            "manual_review": None,
        }))
        self.assertEqual(code, 0, error)
        self.assertEqual(self.sent["target"], {
            "start_line": 6, "end_line": 6, "lines": ["        return ssl._create_unverified_context()"],
        })
        self.assertIn("if available():", self.sent["prefix"])
        references = {block["role"]: block for block in self.sent["related_excerpts"]}
        self.assertEqual(references["caller"]["path"], caller)
        self.assertEqual(references["caller"]["first_line"], 3)
        self.assertIn("return tls.tls_context()", references["caller"]["source"])
        self.assertIn("return True", references["helper"]["source"])
        self.assertIn("assert connect()", references["test"]["source"])
        self.assertTrue(references["enclosing"]["truncated"])
        self.assertIn(f"+++ b/{target}", json.loads(output)["diff"])
        self.assertNotIn(caller, json.loads(output)["diff"])

        self.record["related_excerpts"] = [related["helper"]] * 7
        self.context.write_text(json.dumps(self.record))
        with patch("openremediate.repair.proposal.HTTPConnection") as provider:
            code, _, error = invoke("propose", str(self.context), "--provider", "ollama", "--model", "fixture-model")
        self.assertEqual(code, 2)
        self.assertIn("context budget", error)
        provider.assert_not_called()

    def test_long_method_uses_a_short_pinned_example_of_the_target_call(self):
        repo = self.source.parent
        self.source.write_text(
            "class Other:\n    def unrelated(self): return self.lookup()\n"
            "class Registry:\n"
            "    def wrong_receiver(self): return other.lookup()\n"
            "    def nested(self):\n        def inner(self): return self.lookup()\n"
            "    def contains(self, key):\n        return self.lookup(key) is not None\n"
            "    def register(self, key):\n" + "        pass\n" * 20 +
            "        if (\n            self.lookup(key)\n        ): return\n"
        )
        subprocess.run([
            "git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qam", "Add registry",
        ], cwd=repo, check=True)
        self.source.write_text("# working tree only\n")

        def related(start, end):
            code, output, error = invoke(
                "context", str(repo), "--file", "greeting.py", "--start-line", str(start),
                "--end-line", str(end), "--description", "Check registration.",
            )
            self.assertEqual(code, 0, error)
            return json.loads(output)["related_excerpts"][0]

        example = related(30, 32)
        self.assertEqual(example["relationship"], "caller")
        self.assertEqual((example["start_line"], example["end_line"]), (7, 8))
        self.assertIn("is not None", example["excerpts"][-1]["text"])
        self.assertFalse(example["truncated"])
        self.assertEqual(related(8, 8)["relationship"], "enclosing")
        self.assertEqual(related(30, 30)["relationship"], "enclosing")

    def test_proposal_is_reviewable_and_leaves_source_untouched(self):
        code, output, error = self.propose(json.dumps({
            "rationale": "Update the default greeting.", "manual_review": None,
            "replacement": {"start_line": 1, "end_line": 1, "lines": ["greeting = 'Welcome!'"]},
        }))
        self.assertEqual(code, 0, error)
        result = json.loads(output)
        self.assertEqual(result["base_commit"], self.record["revision"])
        self.assertEqual((result["provider"], result["model"]), ("ollama", "fixture-model"))
        self.assertEqual(result["diff"], DIFF.replace("@@ -1 +1 @@", "@@ -1,1 +1,1 @@"))
        self.assertIsNone(result["manual_review"])
        self.assertEqual(self.source.read_bytes(), FIXTURE.read_bytes())

    def test_scanner_metadata_is_saved_in_proposal(self):
        metadata = {
            "rule_id": "example-rule", "path": "greeting.py", "fingerprint": "a" * 64,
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
            "replacement": {"start_line": 1, "end_line": 1, "lines": ["greeting = 'Welcome!'"]},
        }))
        self.assertEqual(code, 0, error)
        proposal = json.loads(output)
        self.assertEqual(proposal["finding_origin"], "scanner")
        self.assertEqual(proposal["scan_finding"], metadata)
        self.assertTrue(proposal["diff"].endswith("\n"))
        self.assertIn("+greeting = 'Welcome!'", proposal["diff"])

    def test_scanner_replacement_cannot_edit_outside_excerpt(self):
        self.record["finding"]["origin"] = "scanner"
        self.context.write_text(json.dumps(self.record))
        code, output, error = self.propose(json.dumps({
            "rationale": "Update another line.", "manual_review": None,
            "replacement": {"start_line": 2, "end_line": 2, "lines": ["replacement"]},
        }))
        self.assertEqual((code, output), (2, ""))
        self.assertIn("supplied excerpt", error)

    def test_partial_range_keeps_explicit_excerpt_boundaries(self):
        self.record["finding"]["end_line"] = 20
        self.context.write_text(json.dumps(self.record))
        code, _, error = self.propose(json.dumps({
            "rationale": "Missing source.", "replacement": None, "manual_review": "Need the rest.",
        }))
        self.assertEqual(code, 0, error)
        self.assertEqual(self.sent["excerpts"], self.record["excerpts"])
        self.assertEqual(self.sent["end_line"], 20)

    def test_manual_review(self):
        self.record.pop("related_excerpts")
        self.context.write_text(json.dumps(self.record))
        code, output, error = self.propose(json.dumps({
            "rationale": "More context is needed.", "replacement": None, "manual_review": "Confirm the expected greeting.",
        }))
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(output)["manual_review"], "Confirm the expected greeting.")

    def test_malformed_and_out_of_scope_responses(self):
        for response, expected in (
            ("not JSON", "Malformed Ollama response"),
            ('{"rationale":"Missing fields"}', "Provider must return"),
            (json.dumps({
                "rationale": "Change another file.", "manual_review": None,
                "replacement": {"path": "another.py", "start_line": 1, "end_line": 1, "lines": ["other"]},
            }), "Replacement must contain"),
            (json.dumps({
                "rationale": "Edit beyond the excerpt.", "manual_review": None,
                "replacement": {"start_line": 2, "end_line": 2, "lines": ["replacement"]},
            }), "supplied excerpt"),
        ):
            with self.subTest(response=response):
                code, output, error = self.propose(response)
                self.assertEqual((code, output), (2, ""))
                self.assertIn(expected, error)
