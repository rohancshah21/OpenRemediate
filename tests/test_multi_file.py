import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_proposal import invoke


class MultiFileRepairTest(unittest.TestCase):
    def test_review_repair_replays_both_changes_and_requires_a_failed_base(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            checkout = root / "checkout"
            shutil.copytree(Path(__file__).parent / "fixtures/review_tenant", checkout)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=checkout, text=True).strip()

            git("init", "-q")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture")
            review = root / "review.json"
            review.write_text(json.dumps({
                "schema_version": 1, "revision": git("rev-parse", "HEAD"),
                "findings": [{"sources": [{"kind": "ollama", "model": "fixture", "candidate": {
                    "explanation": "Use the document tenant in the authorization comparison.",
                    "citations": [
                        {"path": "documents.py", "start_line": 7, "end_line": 7},
                        {"path": "policy.py", "start_line": 4, "end_line": 5},
                    ],
                }}]}],
            }))
            code, output, error = invoke(
                "context", str(checkout), "--review-report", str(review), "--finding-index", "0",
            )
            self.assertEqual(code, 0, error)
            context = root / "context.json"
            context.write_text(output)
            model_result = {
                "rationale": "Compare the authenticated and document tenants explicitly.",
                "manual_review": None,
                "edits": [
                    {"path": "documents.py", "start_line": 7, "end_line": 7, "lines": [
                        '    if not can_read_document(request_tenant=request_tenant, document_tenant=document["tenant"]):',
                    ]},
                    {"path": "policy.py", "start_line": 4, "end_line": 4, "lines": [
                        "def can_read_document(*, request_tenant: str, document_tenant: str) -> bool:",
                    ]},
                ],
            }
            args = ("propose", str(context), "--provider", "ollama", "--model", "fixture", "--allow-file", "policy.py")
            with patch("openremediate.repair.proposal.OllamaProvider.request_structured", return_value=model_result):
                code, output, error = invoke(*args)
                self.assertEqual(code, 0, error)
                proposal = root / "proposal.json"
                proposal.write_text(output)
                model_result["edits"][1]["path"] = "unexpected.py"
                code, output, error = invoke(*args)
                self.assertEqual((code, output), (2, ""))
                self.assertIn("unapproved", error)
            check = (
                "from documents import read_document\n"
                "assert read_document('a', {'tenant': 'a', 'body': 'ok'}) == 'ok'\n"
                "try:\n    read_document('a', {'tenant': 'b', 'body': 'synthetic'})\n"
                "except PermissionError:\n    pass\nelse:\n    raise AssertionError('tenant boundary')\n"
            )
            bundle = root / "bundle.json"
            code, output, error = invoke(
                "validate", str(checkout), str(proposal), "--bundle", str(bundle),
                "--check", sys.executable, "-c", check,
            )
            self.assertEqual(code, 0, error)
            checked = json.loads(output)
            self.assertEqual(checked["files_changed"], ["documents.py", "policy.py"])
            self.assertEqual(checked["checks"]["base"]["status"], "failed")
            self.assertEqual(checked["verification"]["status"], "verified")
            recipient = root / "recipient"
            git("clone", "-q", str(checkout), str(recipient))
            code, output, error = invoke("replay", str(recipient), str(bundle))
            self.assertEqual(code, 0, error)
            self.assertEqual(json.loads(output)["verification"]["status"], "unverified")
            code, output, error = invoke("replay", str(recipient), str(bundle), "--run-check")
            self.assertEqual(code, 0, error)
            reproduced = json.loads(output)
            self.assertEqual(reproduced["verification"], checked["verification"])
            self.assertEqual(reproduced["diff_sha256"], checked["diff_sha256"])
            changed = json.loads(bundle.read_text())
            changed["validation"]["files_changed"].pop()
            tampered = root / "tampered.json"
            tampered.write_text(json.dumps(changed))
            code, _, error = invoke("replay", str(recipient), str(tampered))
            self.assertEqual(code, 2)
            self.assertIn("file list", error)
            changed = json.loads(bundle.read_text())
            changed["validation"]["checks"]["base"]["status"] = "passed"
            tampered.write_text(json.dumps(changed))
            code, _, error = invoke("replay", str(recipient), str(tampered))
            self.assertEqual(code, 2)
            self.assertIn("behavior verdict", error)
            code, output, error = invoke(
                "validate", str(checkout), str(proposal), "--check", sys.executable, "-c", "pass",
            )
            self.assertEqual(code, 0, error)
            self.assertEqual(json.loads(output)["verification"]["status"], "unverified")
