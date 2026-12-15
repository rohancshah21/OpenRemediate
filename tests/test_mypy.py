import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openremediate.mypy_rescan import MYPY_CONFIG, MypyRescan
from test_proposal import invoke


FIXTURE = Path(__file__).with_name("fixtures") / "mypy_return.py"
CHECK = 'from mypy_return import greeting; assert greeting() == "42"'


class MypyTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.source = self.repo / FIXTURE.name
        shutil.copyfile(FIXTURE, self.source)
        (self.repo / "mypy.ini").write_text("[mypy]\nignore_errors = True\n")
        for command in (
            ("init", "-q"),
            ("add", "--", FIXTURE.name, "mypy.ini"),
            ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"),
        ):
            subprocess.run(["git", *command], cwd=self.repo, check=True)
        self.revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.repo, text=True).strip()
        self.report = self.root / "mypy.jsonl"

    def context(self, selection):
        return invoke(
            "context", str(self.repo), "--mypy-report", str(self.report),
            "--revision", self.revision, "--result-id", selection,
        )

    def test_mypy_intake_rejects_missing_selection_and_paths_outside_checkout(self):
        self.report.write_text(json.dumps({
            "file": "../outside.py", "line": 2, "column": 11, "message": "Incompatible return type",
            "severity": "error", "code": "return-value",
        }) + "\n")
        for index, diagnostic in (("1", "was not found"), ("0", "inside the checkout")):
            code, output, stderr = self.context(index)
            self.assertEqual((code, output), (2, ""))
            self.assertIn(diagnostic, stderr)

    def test_mypy_verifies_saved_proposal_and_replays_in_second_checkout(self):
        executable = shutil.which("mypy")
        profile = MypyRescan({})
        if not executable or not profile.matches_version(subprocess.check_output(
            [executable, "--version"], text=True,
        ).strip()):
            self.skipTest(f"Install mypy=={profile.version} to exercise the real verifier.")

        result = subprocess.run(
            [executable, *MYPY_CONFIG, FIXTURE.name],
            cwd=self.repo, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.report.write_text(result.stdout)
        code, output, stderr = self.context("0")
        self.assertEqual(code, 0, stderr)
        context = json.loads(output)
        metadata = context["analyzer_finding"]
        self.assertEqual(
            (metadata["analyzer"], metadata["rule_id"], metadata["path"], metadata["start_line"]),
            ("mypy", "return-value", FIXTURE.name, 2),
        )
        self.assertEqual(metadata["commit_sha"], self.revision)
        context_file = self.root / "context.json"
        context_file.write_text(output)
        proposal_file = self.root / "proposal.json"

        def propose(lines):
            with patch("openremediate.proposal.OllamaProvider.request", return_value={
                "rationale": "Return the greeting as text.", "manual_review": None,
                "replacement": {"start_line": 2, "end_line": 2, "lines": lines},
            }) as model:
                code, output, stderr = invoke(
                    "propose", str(context_file), "--provider", "ollama", "--model", "fixture-model",
                )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(model.call_args.kwargs, {"edit_lines": True})
            self.assertEqual(json.loads(output)["analyzer_finding"], metadata)
            proposal_file.write_text(output)

        def validate(*args, expected_code=0, run_check=True):
            check = ("--check", sys.executable, "-c", CHECK) if run_check else ()
            code, output, stderr = invoke(
                "validate", str(self.repo), str(proposal_file), "--verify-analyzer", "mypy", *args, *check,
            )
            self.assertEqual(code, expected_code, stderr or output)
            return json.loads(output)

        propose(['    return "42"'])
        bundle = self.root / "bundle.json"
        fixed = validate("--bundle", str(bundle))
        self.assertEqual(fixed["verification"], {"status": "verified", "reasons": []})
        self.assertEqual(fixed["scanner"]["base"]["status"], "present")
        self.assertEqual(fixed["scanner"]["patched"]["status"], "absent")
        self.assertEqual(fixed["scanner"]["new_findings"], [])
        self.assertEqual(fixed["checks"]["base"]["status"], "failed")
        self.assertEqual(fixed["checks"]["patched"]["status"], "passed")
        self.assertEqual(fixed["analyzer_recipe"]["version"], profile.version)
        self.assertEqual(validate(run_check=False)["verification"]["status"], "unverified")

        clone = self.root / "replay"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True)
        with patch("openremediate.proposal.OllamaProvider.request", side_effect=AssertionError("Offline replay")):
            code, output, stderr = invoke("replay", str(clone), str(bundle), "--run-check")
            self.assertEqual(code, 0, stderr)
            replayed = json.loads(output)
            code, output, stderr = invoke("replay", str(clone), str(bundle))
            self.assertEqual(code, 0, stderr)
            self.assertEqual(json.loads(output)["verification"]["status"], "unverified")
        for key in ("verification", "scanner", "checks", "analyzer_recipe"):
            self.assertEqual(replayed[key], fixed[key])
        self.assertEqual(replayed["recorded_verification"], fixed["verification"])

        # Keep the original mismatch while adding an inline suppression.
        propose(["    return 42  # type: ignore[return-value]"])
        suppressed = validate(expected_code=1)
        self.assertEqual(suppressed["verification"]["status"], "unverified")
        self.assertTrue(suppressed["scanner"]["suppression_added"])
        self.assertIn("suppression", " ".join(suppressed["verification"]["reasons"]))

        propose(['    return "42"  # type: ignore'])
        fixed_with_ignore = validate()
        self.assertEqual(fixed_with_ignore["checks"]["patched"]["status"], "passed")
        self.assertEqual(fixed_with_ignore["verification"]["status"], "unverified")

        # A passing behavior check cannot hide a new diagnostic.
        propose(['    value: int = "unused"', '    return "42"'])
        regressed = validate()
        self.assertEqual(regressed["checks"]["patched"]["status"], "passed")
        self.assertEqual(regressed["scanner"]["patched"]["status"], "absent")
        self.assertEqual([item["rule_id"] for item in regressed["scanner"]["new_findings"]], ["assignment"])
        self.assertEqual(regressed["verification"]["status"], "unverified")

        propose(['    return "wrong"'])
        wrong = validate(expected_code=1)
        self.assertEqual(wrong["scanner"]["new_findings"], [])
        self.assertEqual(wrong["scanner"]["patched"]["status"], "absent")
        self.assertEqual(wrong["verification"]["status"], "unverified")
        for checkout in (self.repo, clone):
            self.assertFalse(subprocess.check_output(["git", "status", "--porcelain"], cwd=checkout, text=True))
