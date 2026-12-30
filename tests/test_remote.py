import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_proposal import FIXTURE, invoke

from openremediate.findings.issue_location import IssueLocator
from openremediate.repository import GitRepository

PUBLIC_URL = "https://github.com/fixtures/greeting.git"
ISSUE_URL = "https://github.com/fixtures/greeting/issues/42"


class PublicIssueTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.workspace = Path(folder.name)
        self.source = self.workspace / "upstream"
        self.source.mkdir()
        self.git("init", "-q")
        greeting = self.source / "greeting.py"
        greeting.write_bytes(FIXTURE.read_bytes())
        self.commit("Original greeting")
        self.original = self.git("rev-parse", "HEAD").strip()
        self.git("tag", "original")
        greeting.write_text("greeting = 'newer commit'\n")
        self.commit("Newer greeting")
        self.head = self.git("rev-parse", "HEAD").strip()
        self.output = self.workspace / "artifacts"

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.source, text=True)

    def commit(self, message):
        self.git("add", "greeting.py")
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
            patch("openremediate.repair.proposal.OllamaProvider.request", return_value=result) as provider,
        ):
            reply = invoke(
                "from-url", url, "--file", "greeting.py", "--start-line", "1", "--end-line", "1",
                "--description", "When I load the page it says hello. Could it say Welcome! instead?\nPlease keep the greeting on the same page.", "--model", "fixture-model",
                "--provider", "ollama", "--output-dir", str(self.output), *extra,
            )
            return reply, provider

    def test_bundle_pins_requested_tag_and_replays(self):
        (code, output, error), provider = self.run_public_issue({
            "rationale": "Update the greeting.", "manual_review": None,
            "replacement": {"start_line": 1, "end_line": 1, "lines": ["greeting = 'Welcome!'"]},
        }, "--ref", "refs/tags/original")
        self.assertEqual(code, 0, error)
        sent = provider.call_args.args[0]
        self.assertIn("'hello'", sent["excerpts"][0]["text"])
        self.assertIn("instead?\nPlease keep", sent["description"])
        report = json.loads(output)
        self.assertEqual(report["status"], "validated")
        self.assertEqual(report["base_commit"], self.original)
        bundle = json.loads(Path(report["bundle"]).read_text())
        self.assertEqual(bundle["proposal"]["source"], {"url": PUBLIC_URL, "ref": "refs/tags/original"})
        self.assertEqual(bundle["base_commit"], self.original)
        self.assertEqual(bundle["validation"]["patch_application"]["status"], "applied")
        recipient = self.workspace / "recipient"
        self.git("clone", "-q", str(self.source), str(recipient))
        with patch("openremediate.repair.proposal.OllamaProvider.request", side_effect=AssertionError("Replay called Ollama")):
            code, replay, error = invoke("replay", str(recipient), report["bundle"])
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(replay)["patch_application"]["status"], "applied")

    def test_issue_only_inputs_locate_and_repair_pinned_source(self):
        for issue_arguments in (
            ("--description", "The greeting says hello. Could it say Welcome! instead?"),
            ("--issue", ISSUE_URL),
        ):
            with (
                self.subTest(issue_arguments=issue_arguments),
                self.local_transport(),
                patch("openremediate.findings.issue_location.HTTPSConnection") as github,
                patch("openremediate.repair.proposal.OllamaProvider.request_structured") as model,
            ):
                response = github.return_value.getresponse.return_value
                response.status = 200
                response.read.return_value = b'{"title":"Update the greeting","body":"It says hello. Use Welcome!"}'
                model.side_effect = [
                    {"location": {"excerpt": 1, "start_line": 1, "end_line": 1}},
                    {
                        "rationale": "Update the greeting.", "manual_review": None,
                        "replacement": {"start_line": 1, "end_line": 1, "lines": ["greeting = 'Welcome!'"]},
                    },
                ]
                artifacts = self.workspace / issue_arguments[0][2:]
                code, output, error = invoke(
                    "from-url", PUBLIC_URL, "--ref", "refs/tags/original", *issue_arguments,
                    "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(artifacts),
                )
                self.assertEqual(code, 0, error)
                model_calls = model.call_args_list
                self.assertEqual(len(model_calls), 2)
                sent = model_calls[0].args[0]
                self.assertIn("hello", sent["excerpts"][0]["source"])
                self.assertEqual(model_calls[1].args[0]["path"], "greeting.py")
                report = json.loads(output)
                self.assertEqual(report["validation"]["patch_application"]["status"], "applied")
                proposal = json.loads(Path(report["proposal"]).read_text())
                self.assertEqual(proposal["base_commit"], self.original)
                self.assertEqual(proposal["source"]["located_at"], {
                    "path": "greeting.py", "start_line": 1, "end_line": 1,
                })
                if issue_arguments[0] == "--issue":
                    github.return_value.request.assert_called_once()
                    self.assertEqual(github.return_value.request.call_args.args[:2], (
                        "GET", "/repos/fixtures/greeting/issues/42",
                    ))
                    self.assertEqual(proposal["source"]["issue_url"], ISSUE_URL)
                    self.assertIn("Update the greeting", sent["description"])
                else:
                    github.assert_not_called()

    def test_location_prefers_named_implementation_in_large_pinned_module(self):
        source = self.source / "convert.py"
        source.write_text(
            "# module header\f\n" + "# padding\n" * 7000 +
            "def normalize_value(value):\n"
            '    """Normalize_value examples.\n' + "    normalize_value(value)\n" * 40 +
            '    """\n    return value.strip()\n'
        )
        (self.source / "test_convert.py").write_text("assert normalize_value('ok') == 'ok'\n")
        self.git("add", "convert.py", "test_convert.py")
        self.commit("Add large module and test")
        source.write_text("# working tree only\n")
        locator = IssueLocator(GitRepository(self.source), self.git("rev-parse", "HEAD").strip(), None)
        excerpts = locator.excerpts("normalize_value drops whitespace")
        self.assertEqual(excerpts[0]["path"], "convert.py")
        self.assertIn({"line": 7045, "text": "    return value.strip()"}, excerpts[0]["lines"])
        self.assertTrue(all(len(block["lines"]) <= 15 for block in excerpts))

    def test_issue_search_respects_byte_budget_and_handles_unparseable_source(self):
        (self.source / "convert.py").write_text("normalize_value(\n")
        self.git("add", "convert.py")
        self.commit("Partial syntax")
        repo = GitRepository(self.source)
        locator = IssueLocator(repo, self.git("rev-parse", "HEAD").strip(), None)
        with patch("openremediate.findings.issue_location.MAX_SEARCH_BYTES", 17):
            matches = locator.excerpts("normalize_value in convert.py")
        self.assertEqual([block["path"] for block in matches], ["convert.py"])
        with patch("openremediate.findings.issue_location.MAX_SEARCH_BYTES", 1):
            self.assertEqual(locator.excerpts("normalize_value in convert.py"), [])

    def test_location_must_cite_visible_lines_even_across_a_gap(self):
        (self.source / "greeting.py").write_text("def greet():\n\n    return 'hello'\n")
        self.commit("Add greeting function")
        provider = Mock()
        locator = IssueLocator(GitRepository(self.source), self.git("rev-parse", "HEAD").strip(), provider)
        location = {"excerpt": 1, "start_line": 2, "end_line": 3}
        provider.request_structured.return_value = {"location": location}
        with self.assertRaisesRegex(ValueError, "outside the retrieved"):
            locator.locate("Change greet")
        location["start_line"] = 1
        self.assertEqual(locator.locate("Change greet")["end_line"], 3)
        sent = provider.request_structured.call_args.args[0]
        self.assertEqual(sent["excerpts"][0]["source"], "1: def greet():\n3:     return 'hello'")

    def test_out_of_range_inferred_location_does_not_request_a_patch(self):
        with self.local_transport(), patch(
            "openremediate.repair.proposal.OllamaProvider.request_structured",
            return_value={"location": {"excerpt": 1, "start_line": 53, "end_line": 53}},
        ) as model:
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--description", "Update the greeting",
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
            )
        self.assertEqual((code, output), (2, ""))
        self.assertIn("outside the retrieved source excerpt", error)
        model.assert_called_once()
        self.assertFalse(self.output.exists())

    def test_issue_must_belong_to_the_requested_repository(self):
        with patch("openremediate.findings.issue_location.HTTPSConnection") as github:
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--issue", "https://github.com/another/project/issues/42",
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
            )
        self.assertEqual((code, output), (2, ""))
        self.assertIn("must belong to the supplied repository", error)
        github.assert_not_called()

    def test_ollama_candidate_can_be_discovered_and_repaired_from_a_url(self):
        scan = {"schema_version": 2, "findings": [], "scanner": {"status": "completed"},
                "provenance": {"commit_sha": self.original, "working_tree": "clean"}}
        candidate = {
            "title": "Unexpected default greeting",
            "explanation": "The default should greet visitors with Welcome.",
            "assumptions": [], "confidence": "high", "scanner_fingerprint": None,
            "citations": [{"path": "greeting.py", "start_line": 1, "end_line": 1}],
        }
        with (
            self.local_transport(),
            patch("openremediate.workflows.remote.PublicScan.scan_checkout", return_value=(scan, 0)),
            patch("openremediate.repair.proposal.OllamaProvider.require_local_model"),
            patch("openremediate.repair.proposal.OllamaProvider.request_structured") as model,
        ):
            model.side_effect = [
                {"candidates": [candidate]},
                {"rationale": "Update the greeting.", "manual_review": None,
                 "replacement": {"start_line": 1, "end_line": 1, "lines": ["greeting = 'Welcome!'"]}},
            ]
            code, output, error = invoke(
                "scan-url", PUBLIC_URL, "--ref", "refs/tags/original", "--model", "fixture-model",
            )
            self.assertEqual(code, 0, error)
            report = json.loads(output)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["review"]["reviewed_modules"][0]["path"], "greeting.py")
            self.assertEqual(report["review"]["findings"][0]["sources"][0]["kind"], "ollama")
            saved = self.workspace / "discovery.json"
            saved.write_text(output)
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--review-report", str(saved), "--finding-index", "0",
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
                "--check", "python3", "-c",
                "from pathlib import Path; assert \"'Welcome!'\" in Path('greeting.py').read_text()",
            )
        self.assertEqual(code, 0, error)
        result = json.loads(output)
        self.assertEqual(result["base_commit"], self.original)
        self.assertEqual(result["validation"]["verification_basis"], "behavior")
        self.assertEqual(result["validation"]["checks"]["base"]["status"], "failed")
        self.assertEqual(result["validation"]["checks"]["patched"]["status"], "passed")
        self.assertEqual(result["validation"]["verification"]["status"], "verified")

    def test_failed_check_retries_once_and_preserves_initial_bundle(self):
        def answer(word):
            return {"rationale": "Update.", "manual_review": None,
                    "replacement": {"start_line": 1, "end_line": 1, "lines": [f"greeting = {word!r}"]}}

        with self.local_transport(), patch("openremediate.repair.proposal.OllamaProvider.request",
                                           side_effect=[answer("Wrong"), answer("Welcome!")]) as model:
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--file", "greeting.py", "--start-line", "1", "--end-line", "1",
                "--description", "Change greeting.", "--model", "fixture", "--provider", "ollama",
                "--output-dir", str(self.output), "--check", "python3", "-c",
                "from greeting import greeting; assert greeting == 'Welcome!', 'private diagnostic'",
            )
        self.assertEqual(code, 0, error)
        self.assertEqual(model.call_count, 2)
        self.assertNotIn("private diagnostic", str(model.call_args))
        result = json.loads(output)
        first = json.loads(Path(result["first_attempt"]).read_text())
        self.assertEqual(first["validation"]["checks"]["patched"]["status"], "failed")
        self.assertEqual(result["validation"]["checks"]["patched"]["status"], "passed")
        self.assertNotEqual(first["diff_sha256"], result["validation"]["diff_sha256"])
        self.assertEqual(json.loads(Path(result["proposal"]).read_text())["source"]["url"], PUBLIC_URL)

    def test_manual_review_is_saved_at_default_head(self):
        reason = "Confirm the intended greeting with the contributor."
        (code, output, error), _ = self.run_public_issue({
            "rationale": "The greeting needs clarification.", "replacement": None, "manual_review": reason,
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
        scanner = {"scanner_version": "test", "ruleset_sha256": "0" * 64, "files_scanned": ["greeting.py"]}
        with (
            self.local_transport(),
            patch("openremediate.analysis.scanner.SemgrepScanner.scan_files", return_value=(scanner, [])),
            patch("openremediate.repair.proposal.OllamaProvider.request") as provider,
        ):
            code, output, error = invoke("scan-url", PUBLIC_URL, "--ref", "refs/tags/original")
            self.assertEqual(code, 0, error)
            report = json.loads(output)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["scanner"]["status"], "completed")
            self.assertEqual(report["scanner"]["files_scanned"], ["greeting.py"])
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
            "openremediate.analysis.scanner.SemgrepScanner.scan_files", side_effect=ValueError("fixture failure"),
        ) as scanner:
            code, output, _ = invoke("scan-url", PUBLIC_URL)
            self.assertEqual(code, 2)
            report = json.loads(output)
            self.assertEqual(report["scanner"]["status"], "failed")
            self.assertIn("fixture failure", report["scanner"]["diagnostic"])

            self.git("rm", "greeting.py")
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

    def test_non_python_source_fails_before_model_request(self):
        (reply, model) = self.run_public_issue({}, "--file", "greeting.js")
        self.assertEqual(reply[:2], (2, ""))
        self.assertIn("ending in .py or .pyi", reply[2])
        model.assert_not_called()

    def test_scan_report_selection_fetches_the_recorded_commit(self):
        fingerprint = "a" * 64
        finding = {
            "fingerprint": fingerprint, "rule_id": "fixture-rule", "path": "greeting.py", "analyzer": "semgrep",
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
            patch("openremediate.repair.proposal.OllamaProvider.request", return_value={
                "rationale": "Update the greeting.", "manual_review": None,
                "replacement": {"start_line": 1, "end_line": 1, "lines": ["greeting = 'Welcome!'"]},
            }) as provider,
            patch("openremediate.analysis.scanner.SemgrepScanner.version", return_value="test"),
            patch("openremediate.analysis.scanner.SemgrepScanner.scan_files",
                  side_effect=[({}, [finding]), ({}, [])]),
        ):
            code, output, error = invoke(
                "from-url", PUBLIC_URL, "--report", str(report_path), "--fingerprint", fingerprint,
                "--provider", "ollama", "--model", "fixture-model", "--output-dir", str(self.output),
            )
        self.assertEqual(code, 0, error)
        sent = provider.call_args.args[0]
        self.assertIn("'hello'", sent["excerpts"][0]["text"])
        self.assertEqual(sent["description"], "Update the original greeting.")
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

    def test_public_repair_rejects_dirty_or_failed_scan_before_fetch(self):
        fingerprint = "a" * 64
        report_path = self.workspace / "invalid.json"
        for working_tree, status in (("dirty", "completed"), ("clean", "failed")):
            report_path.write_text(json.dumps({
                "schema_version": 2,
                "source": {"url": PUBLIC_URL, "ref": "HEAD"},
                "provenance": {"commit_sha": self.original, "working_tree": working_tree},
                "scanner": {"status": status},
                "findings": [{
                    "fingerprint": fingerprint, "rule_id": "fixture-rule", "path": "greeting.py",
                    "start": {"line": 1}, "end": {"line": 1}, "message": "Use the expected default.",
                }],
            }))
            with patch("openremediate.workflows.remote.PublicGitSource.fetch") as fetch:
                code, _, error = invoke(
                    "from-url", PUBLIC_URL, "--report", str(report_path), "--fingerprint", fingerprint,
                    "--provider", "ollama", "--model", "fixture", "--output-dir", str(self.output),
                )
            self.assertEqual(code, 2)
            self.assertIn("clean, pinned checkout", error)
            fetch.assert_not_called()
