import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from difflib import unified_diff
from pathlib import Path
from unittest.mock import patch

from openremediate.ruff import RUFF_VERSION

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
        self.report = self.root / "ruff.sarif"
        self.result = {
            "ruleId": "F401",
            "message": {"text": "`math` imported but unused"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": self.source.as_uri()},
                "region": {"startLine": 1, "endLine": 1},
            }}],
        }
        self.run = {"tool": {"driver": {"name": "ruff", "version": RUFF_VERSION}}, "results": [self.result]}

    def context(self, *selection):
        self.report.write_text(json.dumps({"version": "2.1.0", "runs": [self.run]}))
        return invoke(
            "context", str(self.repo), "--sarif", str(self.report), "--revision", self.revision, *selection,
        )

    def test_selected_ruff_result_reuses_proposal_validation_and_replay(self):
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
            ("ruff", "F401", "`math` imported but unused", "greeting.py", 1, 1),
        )
        self.assertEqual(record["excerpts"][0]["text"], "import math")
        context_path = self.root / "context.json"
        context_path.write_text(output)
        with patch("openremediate.proposal.OllamaProvider.request", return_value={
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
        self.assertIn("ruff", report["verification"]["reasons"][0])

        clone = self.root / "replay"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True)
        code, output, stderr = invoke("replay", str(clone), str(bundle), "--run-check")
        self.assertEqual(code, 0, stderr)
        replay = json.loads(output)
        self.assertEqual(replay["recorded_verification"], report["verification"])
        self.assertEqual(replay["verification"], report["verification"])
        self.assertEqual(replay["analyzer_finding"], record["analyzer_finding"])

    def test_missing_and_outside_selections_fail_before_model(self):
        with patch("openremediate.proposal.OllamaProvider.request") as model:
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

    def ruff_proposal(self, replacement):
        code, output, stderr = self.context("--result-id", "0:0")
        self.assertEqual(code, 0, stderr)
        proposal = self.root / "ruff-proposal.json"
        proposal.write_text(json.dumps({
            "schema_version": 1,
            "base_commit": self.revision,
            "path": "greeting.py",
            "finding_origin": "sarif",
            "analyzer_finding": json.loads(output)["analyzer_finding"],
            "diff": "".join(unified_diff(
                self.original_source.splitlines(keepends=True),
                self.original_source.replace("import math\n", replacement, 1).splitlines(keepends=True),
                fromfile="a/greeting.py", tofile="b/greeting.py",
            )),
        }))
        return proposal

    def validate_ruff(self, replacement, *args):
        proposal = self.ruff_proposal(replacement)
        code, output, stderr = invoke("validate", str(self.repo), str(proposal), "--verify-ruff", *args)
        self.assertEqual(code, 0, stderr or output)
        return json.loads(output)

    def test_pinned_ruff_checks_from_a_second_checkout(self):
        executable = shutil.which("ruff")
        if not executable or subprocess.check_output([executable, "--version"], text=True).strip() != f"ruff {RUFF_VERSION}":
            self.skipTest(f"Install ruff=={RUFF_VERSION} to run the real verifier checks.")

        # Checkout-provided configuration cannot disable the verifier's rule.
        (self.repo / "ruff.toml").write_text('[lint]\nignore = ["F401"]\n')
        subprocess.run(["git", "add", "ruff.toml"], cwd=self.repo, check=True)
        subprocess.run([
            "git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Add project Ruff settings",
        ], cwd=self.repo, check=True)
        self.revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=self.repo).strip()
        sarif = subprocess.run(
            [executable, "check", "--isolated", "--no-cache", "--select", "F401",
             "--output-format", "sarif", "greeting.py"],
            cwd=self.repo, capture_output=True, text=True,
        )
        self.assertEqual(sarif.returncode, 1, sarif.stderr)
        self.run = json.loads(sarif.stdout)["runs"][0]

        bundle = self.root / "ruff-bundle.json"
        removed = self.validate_ruff("", "--bundle", str(bundle))
        self.assertEqual(removed["verification"], {"status": "verified", "reasons": []})
        self.assertEqual(removed["scanner"]["base"]["status"], "present")
        self.assertEqual(removed["scanner"]["patched"]["status"], "absent")
        self.assertEqual(removed["scanner"]["new_findings"], [])
        self.assertEqual(removed["analyzer_recipe"]["version"], RUFF_VERSION)
        self.assertEqual(removed["analyzer_recipe"]["scope"], {"kind": "file", "path": "greeting.py"})

        clone = self.root / "ruff-replay"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True)
        with patch("openremediate.proposal.OllamaProvider.request") as model:
            code, output, stderr = invoke("replay", str(clone), str(bundle))
            model.assert_not_called()
        self.assertEqual(code, 0, stderr)
        replay = json.loads(output)
        for key in ("verification", "scanner", "analyzer_recipe"):
            self.assertEqual(replay[key], removed[key])
        self.assertEqual(replay["recorded_verification"], removed["verification"])

        legacy = json.loads(bundle.read_text())
        legacy_report = legacy["validation"]
        legacy_report["ruff_recipe"] = legacy_report.pop("analyzer_recipe")
        legacy_path = self.root / "legacy-ruff-bundle.json"
        legacy_path.write_text(json.dumps(legacy))
        code, output, stderr = invoke("replay", str(clone), str(legacy_path))
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(output)["verification"], removed["verification"])

        tampered = json.loads(bundle.read_text())
        tampered["validation"]["analyzer_recipe"]["configuration"].extend(["--ignore", "F401"])
        bundle.write_text(json.dumps(tampered))
        with patch("openremediate.ruff.RuffRescan._executable") as ruff:
            code, output, stderr = invoke("replay", str(clone), str(bundle))
            ruff.assert_not_called()
        self.assertEqual((code, output), (2, ""))
        self.assertIn("trusted profile", stderr)

        for changed in ("import math  # noqa: F401\n", "# ruff: ignore[F401]\nimport math\n"):
            suppressed = self.validate_ruff(changed)
            self.assertEqual(suppressed["scanner"]["patched"]["status"], "present")
            self.assertEqual(suppressed["verification"]["status"], "unverified")
            self.assertIn("suppression", " ".join(suppressed["verification"]["reasons"]))

        shifted = self.validate_ruff("# Utilities\nimport math\n")
        self.assertEqual(shifted["scanner"]["patched"]["status"], "present")
        self.assertEqual(shifted["scanner"]["patched"]["matches"][0]["start"]["line"], 2)
        self.assertEqual(shifted["scanner"]["new_findings"], [])

        replaced = self.validate_ruff("import os\n")
        self.assertEqual(replaced["scanner"]["patched"]["status"], "absent")
        self.assertEqual([item["rule_id"] for item in replaced["scanner"]["new_findings"]], ["F401"])
        self.assertEqual(replaced["verification"]["status"], "unverified")
        self.assertFalse(subprocess.check_output(["git", "status", "--porcelain"], cwd=self.repo, text=True))

    def test_ruff_tooling_failures_preserve_patch_result(self):
        with patch("openremediate.analyzer.shutil.which", return_value=None):
            missing = self.validate_ruff("")
        with patch("openremediate.analyzer.shutil.which", return_value=sys.executable):
            wrong_version = self.validate_ruff("")
        self.run["tool"]["driver"]["version"] = "0.0.0"
        mismatch = self.validate_ruff("")
        for report, diagnostic in (
            (missing, f"Install it with python -m pip install ruff=={RUFF_VERSION}"),
            (wrong_version, f"Expected Ruff {RUFF_VERSION} for verification, found Python"),
            (mismatch, f"Imported Ruff version 0.0.0 differs from the pinned {RUFF_VERSION}"),
        ):
            self.assertEqual(report["patch_application"]["status"], "applied")
            self.assertEqual(report["scanner"]["status"], "failed")
            self.assertIn(diagnostic, report["scanner"]["diagnostic"])
            self.assertEqual(report["verification"]["status"], "unverified")
            self.assertIn(diagnostic, " ".join(report["verification"]["reasons"]))
