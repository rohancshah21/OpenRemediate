import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_proposal import DIFF, FIXTURE, invoke


CHECK = (
    sys.executable, "-c",
    "from pathlib import Path; import sys; "
    "source = Path('greeting.js').read_text(); print(source, end=''); "
    "sys.exit(0 if \"'Welcome!'\" in source else 1)",
)


class ValidationTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        parent = Path(folder.name)
        self.checkout = parent / "repo"
        self.checkout.mkdir()
        self.source = self.checkout / "greeting.js"
        self.source.write_bytes(FIXTURE.read_bytes())
        self.git("init", "-q")
        self.git("add", "greeting.js")
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Fixture",
        )
        self.revision = self.git("rev-parse", "HEAD").strip()
        self.proposal = parent / "proposal.json"

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.checkout, text=True)

    def validate(self, diff=DIFF, check=None, **metadata):
        self.proposal.write_text(json.dumps({
            "schema_version": 1, "base_commit": self.revision,
            "path": "greeting.js", "diff": diff, **metadata,
        }))
        args = ("--check", *check) if check is not None else ()
        before = (self.git("status", "--porcelain"), self.source.read_bytes())
        with patch(
            "openremediate.proposal.HTTPConnection",
            side_effect=AssertionError("Validation must work with Ollama unavailable."),
        ):
            code, stdout, stderr = invoke("validate", str(self.checkout), str(self.proposal), *args)
        self.assertEqual(stderr, "")
        self.assertEqual((self.git("status", "--porcelain"), self.source.read_bytes()), before)
        report = json.loads(stdout)
        self.assertEqual(report["base_commit"], self.revision)
        self.assertEqual(report["diff_sha256"], hashlib.sha256(diff.encode()).hexdigest())
        return code, report

    def test_replays_at_the_recorded_commit(self):
        self.source.write_text("export const greeting = 'newer commit';\n")
        self.git("add", "greeting.js")
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Newer commit",
        )
        self.source.write_text("export const greeting = 'uncommitted edit';\n")
        code, report = self.validate(check=CHECK)
        self.assertEqual(code, 0)
        self.assertEqual(report["patch_application"]["status"], "applied")
        base, patched = report["checks"]["base"], report["checks"]["patched"]
        self.assertEqual((base["status"], base["exit_code"]), ("failed", 1))
        self.assertEqual((patched["status"], patched["exit_code"]), ("passed", 0))
        self.assertIn("'hello'", base["stdout"])
        self.assertIn("'Welcome!'", patched["stdout"])

    def test_patch_application_failure_skips_patched_check(self):
        code, report = self.validate(diff=DIFF.replace("'hello'", "'wrong base'"), check=CHECK)
        self.assertEqual(code, 1)
        self.assertEqual(report["patch_application"]["status"], "failed")
        self.assertTrue(report["patch_application"]["diagnostic"])
        self.assertEqual(report["checks"]["base"]["status"], "failed")
        self.assertEqual(report["checks"]["patched"]["status"], "skipped")

    def test_behavior_failure_is_reported_after_successful_application(self):
        code, report = self.validate(check=(sys.executable, "-c", "raise SystemExit(7)"))
        self.assertEqual(code, 1)
        self.assertEqual(report["patch_application"]["status"], "applied")
        patched = report["checks"]["patched"]
        self.assertEqual((patched["status"], patched["exit_code"]), ("failed", 7))

    def test_omitted_behavior_check(self):
        code, report = self.validate()
        self.assertEqual(code, 0)
        self.assertEqual(report["patch_application"]["status"], "applied")
        self.assertIsNone(report["check_command"])
        self.assertEqual(report["verification"]["status"], "unverified")
        self.assertIn("The Semgrep rescan was skipped.", report["verification"]["reasons"])
        self.assertEqual(report["scanner"]["status"], "skipped")
        self.assertIn("no scanner metadata", report["scanner"]["reason"])
        for check in report["checks"].values():
            self.assertEqual(check["status"], "omitted")

    def test_contributor_issue_skips_rescan(self):
        code, report = self.validate(check=CHECK, finding_origin="manual")
        self.assertEqual(code, 0)
        self.assertEqual(report["scanner"], {
            "status": "skipped", "reason": "Contributor-reported finding.",
        })
