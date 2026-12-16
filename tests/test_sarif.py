import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_proposal import invoke


class SarifTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.source = self.repo / "greeting.py"
        self.original_source = 'import math\n\nmessage = "hello"\nprint(message)\n'
        self.source.write_text(self.original_source)
        for args in (
            ("init", "-q"),
            ("add", "greeting.py"),
            ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"),
        ):
            subprocess.run(["git", *args], cwd=self.repo, check=True)
        self.revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.repo, text=True,
        ).strip()
        self.report = self.root / "fixture-analyzer.sarif"
        self.result = {
            "ruleId": "F401",
            "message": {"text": "`math` imported but unused"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": self.source.as_uri()},
                "region": {"startLine": 1, "endLine": 1},
            }}],
        }
        self.run = {"tool": {"driver": {"name": "fixture-analyzer", "version": "1.0"}}, "results": [self.result]}

    def context(self, *selection):
        self.report.write_text(json.dumps({"version": "2.1.0", "runs": [self.run]}))
        return invoke(
            "context", str(self.repo), "--sarif", str(self.report), "--revision", self.revision, *selection,
        )

    def test_selected_external_result_reuses_proposal_validation_and_replay(self):
        # The report remains bound to the scanned commit even when the worktree changes.
        self.source.write_text("print('uncommitted edit')\n")
        code, output, stderr = self.context("--result-id", "0:0")
        self.assertEqual(code, 0, stderr)
        record = json.loads(output)
        finding = record["finding"]
        self.assertEqual(record["revision"], self.revision)
        self.assertEqual(
            (finding["analyzer"], finding["rule_id"], finding["description"], finding["path"],
             finding["start_line"], finding["end_line"]),
            ("fixture-analyzer", "F401", "`math` imported but unused", "greeting.py", 1, 1),
        )
        self.assertEqual(record["excerpts"][0]["text"], "import math")
        context_path = self.root / "context.json"
        context_path.write_text(output)
        with patch("openremediate.repair.proposal.OllamaProvider.request", return_value={
            "rationale": "Remove the unused import.", "manual_review": None,
            "replacement": {"start_line": 1, "end_line": 1, "lines": []},
        }) as model:
            code, output, stderr = invoke(
                "propose", str(context_path), "--provider", "ollama", "--model", "fixture-model",
            )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(model.call_args.kwargs, {"edit_lines": True})
        proposal = self.root / "proposal.json"
        proposal.write_text(output)
        self.assertEqual(json.loads(output)["analyzer_finding"], record["analyzer_finding"])
        self.assertIn("-import math", json.loads(output)["diff"])
        bundle = self.root / "bundle.json"
        code, output, stderr = invoke(
            "validate", str(self.repo), str(proposal), "--bundle", str(bundle), "--check",
            sys.executable, "greeting.py",
        )
        self.assertEqual(code, 0, stderr)
        report = json.loads(output)
        self.assertEqual(report["patch_application"]["status"], "applied")
        self.assertEqual(report["checks"]["patched"]["stdout"], "hello\n")
        self.assertEqual(report["verification"]["status"], "unavailable")
        self.assertIn("fixture-analyzer", report["verification"]["reasons"][0])

        clone = self.root / "replay"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True)
        code, output, stderr = invoke("replay", str(clone), str(bundle), "--run-check")
        self.assertEqual(code, 0, stderr)
        replay = json.loads(output)
        self.assertEqual(replay["recorded_verification"], report["verification"])
        self.assertEqual(replay["verification"], report["verification"])
        self.assertEqual(replay["analyzer_finding"], record["analyzer_finding"])

    def test_missing_and_outside_selections_fail_before_model(self):
        with patch("openremediate.repair.proposal.OllamaProvider.request") as model:
            for flags, diagnostic in (
                ((), "requires --result-id"),
                (("--result-id", "0:1"), "was not found"),
            ):
                code, output, stderr = self.context(*flags)
                self.assertEqual((code, output), (2, ""))
                self.assertIn(diagnostic, stderr)
            artifact = self.result["locations"][0]["physicalLocation"]["artifactLocation"]
            for uri in ("../outside.py", "%2e%2e/outside.py", (self.root / "outside.py").as_uri()):
                artifact["uri"] = uri
                code, output, stderr = self.context("--result-id", "0:0")
                self.assertEqual((code, output), (2, ""))
                self.assertIn("checkout", stderr)
            model.assert_not_called()

    def test_accepts_guid_and_an_indexed_artifact_with_a_local_base(self):
        self.result["guid"] = "e163ccd0-0bcc-4290-82e4-72f827ec28ae"
        self.result["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
        self.run["artifacts"] = [{"location": {"uri": "greeting.py", "uriBaseId": "SRCROOT"}}]
        self.run["originalUriBaseIds"] = {"SRCROOT": {"uri": self.repo.as_uri() + "/"}}
        code, output, stderr = self.context("--result-id", self.result["guid"])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(output)["finding"]["path"], "greeting.py")

    def test_rejects_conflicting_report_revision(self):
        self.run["versionControlProvenance"] = [{"revisionId": "0" * 40}]
        code, output, stderr = self.context("--result-id", "0:0")
        self.assertEqual((code, output), (2, ""))
        self.assertIn("recorded revision does not match", stderr)
