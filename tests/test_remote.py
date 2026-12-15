import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openremediate.repository import GitRepository

from test_proposal import DIFF, FIXTURE, invoke


PUBLIC_URL = "https://example.org/fixtures/greeting.git"


class PublicIssueTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.workspace = Path(folder.name)
        self.source = self.workspace / "upstream"
        self.source.mkdir()
        self.git("init", "-q")
        greeting = self.source / "greeting.js"
        greeting.write_bytes(FIXTURE.read_bytes())
        self.commit("Original greeting")
        self.original = self.git("rev-parse", "HEAD").strip()
        self.git("tag", "original")
        greeting.write_text("export const greeting = 'newer commit';\n")
        self.commit("Newer greeting")
        self.head = self.git("rev-parse", "HEAD").strip()
        self.output = self.workspace / "artifacts"

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.source, text=True)

    def commit(self, message):
        self.git("add", "greeting.js")
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", message,
        )

    def local_transport(self):
        run_git = GitRepository.run

        def use_local_transport(repository, *args, **kwargs):
            if PUBLIC_URL not in args:
                return run_git(repository, *args, **kwargs)
            self.assertEqual(repository.env["GIT_ALLOW_PROTOCOL"], "https")
            self.assertEqual(repository.env["GIT_TERMINAL_PROMPT"], "0")
            local = GitRepository(repository.path, env={**repository.env, "GIT_ALLOW_PROTOCOL": "file"})
            fetch_url = self.source.as_uri()
            return run_git(local, *(fetch_url if arg == PUBLIC_URL else arg for arg in args), **kwargs)

        return patch.object(GitRepository, "run", use_local_transport)

    def run_public_issue(self, result, *extra, url=PUBLIC_URL):
        with (
            self.local_transport(),
            patch("openremediate.proposal.OllamaProvider.request", return_value=result) as provider,
        ):
            reply = invoke(
                "from-url", url, "--file", "greeting.js", "--start-line", "1", "--end-line", "1",
                "--description", "Change the greeting to Welcome!", "--model", "fixture-model",
                "--provider", "ollama", "--output-dir", str(self.output), *extra,
            )
            return reply, provider

    def test_bundle_pins_requested_tag_and_replays(self):
        (code, output, error), provider = self.run_public_issue({
            "rationale": "Update the greeting.", "diff": DIFF, "manual_review": None,
        }, "--ref", "refs/tags/original")
        self.assertEqual(code, 0, error)
        self.assertIn("'hello'", provider.call_args.args[0]["excerpts"][0]["text"])
        report = json.loads(output)
        self.assertEqual(report["status"], "validated")
        self.assertEqual(report["base_commit"], self.original)
        bundle = json.loads(Path(report["bundle"]).read_text())
        self.assertEqual(bundle["proposal"]["source"], {"url": PUBLIC_URL, "ref": "refs/tags/original"})
        self.assertEqual(bundle["base_commit"], self.original)
        self.assertEqual(bundle["validation"]["patch_application"]["status"], "applied")
        recipient = self.workspace / "recipient"
        self.git("clone", "-q", str(self.source), str(recipient))
        with patch("openremediate.proposal.OllamaProvider.request", side_effect=AssertionError("Replay called Ollama")):
            code, replay, error = invoke("replay", str(recipient), report["bundle"])
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(replay)["patch_application"]["status"], "applied")

    def test_manual_review_is_saved_at_default_head(self):
        reason = "Confirm the intended greeting with the contributor."
        (code, output, error), _ = self.run_public_issue({
            "rationale": "The greeting needs clarification.", "diff": None, "manual_review": reason,
        })
        self.assertEqual(code, 0, error)
        report = json.loads(output)
        self.assertEqual((report["status"], report["reason"], report["base_commit"]), (
            "manual_review", reason, self.head,
        ))
        self.assertEqual(json.loads(Path(report["proposal"]).read_text())["manual_review"], reason)
        self.assertFalse((self.output / "validation-bundle.json").exists())

    def test_unavailable_ref_and_non_https_url_fail_before_model_request(self):
        for extra, url, diagnostic in (
            (("--ref", "refs/heads/unavailable"), PUBLIC_URL, "Cannot fetch Git ref"),
            ((), self.source.as_uri(), "Expected a public HTTPS Git URL"),
        ):
            with self.subTest(url=url, extra=extra):
                (code, output, error), provider = self.run_public_issue({}, *extra, url=url)
                self.assertEqual((code, output), (2, ""))
                self.assertIn(diagnostic, error)
                provider.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_scan_url_returns_empty_report_and_rejects_missing_selection(self):
        scanner = {"scanner_version": "test", "ruleset_sha256": "0" * 64, "files_scanned": ["greeting.js"]}
        with (
            self.local_transport(),
            patch("openremediate.scanner.SemgrepScanner.scan_files", return_value=(scanner, [])),
            patch("openremediate.proposal.OllamaProvider.request") as provider,
        ):
            code, output, error = invoke("scan-url", PUBLIC_URL, "--ref", "refs/tags/original")
            self.assertEqual(code, 0, error)
            report = json.loads(output)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["scanner"]["status"], "completed")
            self.assertEqual(report["scanner"]["files_scanned"], ["greeting.js"])
            self.assertEqual(report["provenance"]["commit_sha"], self.original)
            self.assertEqual(report["source"], {"url": PUBLIC_URL, "ref": "refs/tags/original"})
            report_path = self.workspace / "scan.json"
            report_path.write_text(output)

            for fingerprint, expected in (
                ((), "requires a SHA-256 finding --fingerprint"),
                (("--fingerprint", "0" * 64), "matching the fingerprint"),
            ):
                code, output, error = invoke(
                    "from-url", PUBLIC_URL, "--report", str(report_path),
                    "--provider", "ollama", "--model", "fixture-model",
                    "--output-dir", str(self.output), *fingerprint,
                )
                self.assertEqual((code, output), (2, ""))
                self.assertIn(expected, error)
            provider.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_scan_url_distinguishes_failure_and_unsupported_scope(self):
        with self.local_transport(), patch(
            "openremediate.scanner.SemgrepScanner.scan_files", side_effect=ValueError("fixture failure"),
        ) as scanner:
            code, output, _ = invoke("scan-url", PUBLIC_URL)
            self.assertEqual(code, 2)
            report = json.loads(output)
            self.assertEqual(report["scanner"]["status"], "failed")
            self.assertIn("fixture failure", report["scanner"]["diagnostic"])

            self.git("rm", "greeting.js")
            (self.source / "main.rs").write_text("fn main() {}\n")
            self.git("add", "main.rs")
            self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "commit", "-qm", "Rust only")
            code, output, error = invoke("scan-url", PUBLIC_URL)
            self.assertEqual(code, 0, error)
            report = json.loads(output)
            self.assertEqual(report["scanner"]["status"], "unsupported")
            self.assertEqual(report["scanner"]["skipped_scope"], [{"path": "main.rs", "reason": "unsupported_file"}])
            self.assertEqual(scanner.call_count, 1)

    def test_scan_url_reports_dependency_findings_and_rust_source_coverage(self):
        self.git("rm", "greeting.js")
        (self.source / "main.rs").write_text("fn main() {}\n")
        (self.source / "Cargo.lock").write_text("version = 3\n")
        self.git("add", "main.rs", "Cargo.lock")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Rust fixture")
        advisory = {"kind": "dependency", "analyzer": "osv-scanner", "fingerprint": "a" * 64, "path": "Cargo.lock",
                    "package": "fixture", "resolved_version": "1.0", "advisory": "TEST-1", "rule_id": "TEST-1"}
        with self.local_transport(), patch(
            "openremediate.dependencies.CargoAdvisoryScan._scan",
            return_value=({"status": "completed", "scanner_version": "2.3.3"}, [advisory]),
        ), patch("openremediate.proposal.OllamaProvider.request") as model:
            code, output, error = invoke("scan-url", PUBLIC_URL)
            self.assertEqual(code, 0, error)
            report = json.loads(output)
            self.assertEqual(report["findings"], [advisory])
            self.assertEqual(report["scanner"]["status"], "unsupported")
            self.assertEqual(report["scanner"]["rust_source"]["status"], "unsupported")
            self.assertEqual(report["dependencies"]["status"], "completed")
            report_path = self.workspace / "dependencies.json"
            report_path.write_text(output)
            code, _, error = invoke(
                "from-url", PUBLIC_URL, "--report", str(report_path), "--fingerprint", advisory["fingerprint"],
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
            )
            self.assertEqual(code, 2)
            self.assertIn("does not support source proposals", error)
            model.assert_not_called()

    def test_ruff_discovery_flows_through_triage_proposal_and_replay(self):
        ruff = shutil.which("ruff")
        if not ruff or subprocess.check_output([ruff, "--version"], text=True).strip() != "ruff 0.17.7":
            self.skipTest("Install ruff==0.17.7 to test native Ruff URL discovery.")
        (self.source / "maintenance.py").write_text("import math\n\nvalue = 3\n")
        self.git("add", "maintenance.py")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Unused import fixture")
        scanner_record = {"scanner_version": "test", "ruleset_sha256": "0" * 64, "files_scanned": ["maintenance.py"]}
        with self.local_transport(), patch(
            "openremediate.scanner.SemgrepScanner.scan_files", return_value=(scanner_record, []),
        ):
            code, output, error = invoke("scan-url", PUBLIC_URL, "--ref", "HEAD")
        self.assertEqual(code, 0, error)
        report = json.loads(output)
        self.assertEqual(report["ruff"]["status"], "completed")
        finding, = report["findings"]
        self.assertEqual((finding["analyzer"], finding["rule_id"]), ("ruff", "F401"))
        report_path = self.workspace / "ruff-scan.json"
        report_path.write_text(output)
        fingerprint = finding["fingerprint"]
        response = {"ranked": [{"fingerprint": fingerprint, "explanation": "math is unused.",
                                "repair_scope": "Remove one import.",
                                "check": "Rerun the recorded analyzer in the checked scope."}]}
        with self.local_transport(), patch(
            "openremediate.proposal.OllamaProvider.request_structured", return_value=response,
        ) as triage:
            code, output, error = invoke("triage", str(report_path), "--model", "fixture-model")
            self.assertEqual(code, 0, error)
            self.assertEqual(json.loads(output)["ranked"], response["ranked"])
            self.assertEqual(triage.call_args.args[0]["findings"][0]["excerpts"][0]["text"], "import math")
            response["ranked"][0]["fingerprint"] = "0" * 64
            code, _, error = invoke("triage", str(report_path), "--model", "fixture-model")
            self.assertEqual(code, 2)
            self.assertIn("unknown or repeated fingerprint", error)

        with self.local_transport(), patch("openremediate.proposal.OllamaProvider.request", return_value={
            "rationale": "Remove the unused import.", "manual_review": None,
            "replacement": {"start_line": 1, "end_line": 1, "lines": []},
        }):
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--report", str(report_path), "--fingerprint", fingerprint,
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
            )
        self.assertEqual(code, 0, error)
        result = json.loads(output)
        self.assertEqual(result["validation"]["verification"]["status"], "verified")
        self.assertEqual(result["validation"]["analyzer_recipe"]["analyzer"], "ruff")
        code, output, error = invoke("replay", str(self.source), result["bundle"])
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(output)["verification"]["status"], "verified")

    def test_scan_report_selection_fetches_the_recorded_commit(self):
        fingerprint = "a" * 64
        finding = {
            "fingerprint": fingerprint, "rule_id": "fixture-rule", "path": "greeting.js", "analyzer": "semgrep",
            "start": {"line": 1}, "end": {"line": 1}, "message": "Update the original greeting.",
        }
        report_path = self.workspace / "scan.json"
        report_path.write_text(json.dumps({
            "schema_version": 2,
            "source": {"url": PUBLIC_URL, "ref": "HEAD"},
            "provenance": {"commit_sha": self.original, "working_tree": "clean",
                           "scanner_version": "test", "ruleset_sha256": "b" * 64},
            "findings": [finding],
        }))
        with (
            self.local_transport(),
            patch("openremediate.proposal.OllamaProvider.request", return_value={
                "rationale": "Update the greeting.", "manual_review": None,
                "replacement": {"start_line": 1, "end_line": 1, "lines": ["export const greeting = 'Welcome!';"]},
            }) as provider,
            patch("openremediate.scanner.SemgrepScanner.version", return_value="test"),
            patch("openremediate.scanner.SemgrepScanner.scan_files",
                  side_effect=[({}, [finding]), ({}, [])]),
        ):
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--report", str(report_path), "--fingerprint", fingerprint,
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
            )
        self.assertEqual(code, 0, error)
        self.assertIn("'hello'", provider.call_args.args[0]["excerpts"][0]["text"])
        result = json.loads(output)
        self.assertEqual(result["base_commit"], self.original)
        bundle = json.loads(Path(result["bundle"]).read_text())
        recorded = bundle["proposal"]["scan_finding"]
        self.assertEqual(recorded["fingerprint"], fingerprint)
        self.assertEqual(recorded["analyzer"], "semgrep")
        self.assertEqual(recorded["provenance"]["commit_sha"], self.original)
        self.assertEqual(recorded["start"]["line"], 1)
        self.assertEqual(provider.call_args.args[0]["rule_id"], "fixture-rule")
        scanner = bundle["validation"]["scanner"]
        self.assertEqual((scanner["base"]["status"], scanner["patched"]["status"]), ("present", "absent"))
