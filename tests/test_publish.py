import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openremediate.bundle import ValidationBundle
from openremediate.proposal import SavedProposal
from openremediate.publish import BundlePublisher, GitHub, GitHubError
from openremediate.repository import GitRepository
from openremediate.validation import ValidationService

from test_proposal import DIFF, FIXTURE, invoke


TARGET = "upstream/greeting"
FORK = "contributor/greeting"
PULL_URL = "https://github.com/upstream/greeting/pull/1"


class PublishTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.repo = root / "upstream"
        self.repo.mkdir()
        self.fork = root / "fork.git"
        self.git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "greeting.js").write_bytes(FIXTURE.read_bytes())
        self.git(self.repo, "add", "greeting.js")
        self.git(
            self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Base fixture",
        )
        self.base = self.git(self.repo, "rev-parse", "HEAD")
        self.call_log = []
        self.pulls = []
        self.create_error = None
        self.branch_tip = self.base
        self.bundle = root / "bundle.json"
        self.write_bundle()

    def write_bundle(self):
        proposal = SavedProposal({
            "schema_version": 1, "base_commit": self.base, "path": "greeting.js",
            "diff": DIFF, "source": {"url": f"https://github.com/{TARGET}.git"},
        })
        validation, code = ValidationService(self.repo).validate(proposal, None)
        self.assertEqual(code, 0)
        ValidationBundle.from_validation(proposal, validation).write(self.bundle)

    @staticmethod
    def git(path, *args):
        return subprocess.check_output(["git", *args], cwd=path, text=True).strip()

    def api(self, endpoint, *, fields=None, payload=None):
        self.call_log.append((endpoint, fields, payload))
        if endpoint == "user":
            return {"login": "contributor", "id": 99}
        if endpoint == f"repos/{TARGET}":
            return {"full_name": TARGET, "name": "greeting", "id": 1, "default_branch": "main"}
        if endpoint == f"repos/{FORK}":
            if not self.fork.exists():
                raise GitHubError("gh: Not Found (HTTP 404)")
            return {"full_name": FORK, "fork": True, "source": {"id": 1}}
        if endpoint == f"repos/{TARGET}/branches/main":
            return {"commit": {"sha": self.branch_tip}}
        if endpoint == f"repos/{TARGET}/compare/{self.base}...{self.branch_tip}":
            return {"merge_base_commit": {"sha": "0" * 40}}
        if endpoint == f"repos/{TARGET}/forks":
            self.assertEqual(payload, {})
            self.git(self.repo, "clone", "-q", "--bare", "--", str(self.repo), str(self.fork))
            return {"full_name": FORK}
        if endpoint == f"repos/{TARGET}/pulls":
            if payload is None:
                self.assertEqual((fields["state"], fields["base"]), ("open", "main"))
                return list(self.pulls)
            if self.create_error is not None:
                raise self.create_error
            self.assertTrue(payload["draft"])
            branch = payload["head"].removeprefix("contributor:")
            self.assertTrue(branch.startswith("openremediate/"))
            text = self.git(self.fork, "show", f"refs/heads/{branch}:greeting.js")
            self.assertEqual(text, "export const greeting = 'Welcome!';")
            self.assertIn("Recorded validation evidence", payload["body"])
            self.assertIn("Behavior check (patched) `omitted`", payload["body"])
            self.assertIn("Semgrep verification `unverified`", payload["body"])
            self.assertIn("The Semgrep rescan was skipped.", payload["body"])
            self.assertIn("openremediate:", payload["body"])
            pull = {"html_url": PULL_URL, "draft": True, "body": payload["body"]}
            self.pulls.append(pull)
            return pull
        self.fail(f"Unexpected GitHub request: {endpoint}")

    def publish(self, response, *extra):
        run = GitRepository.run

        def local_git(repo, *args, **kwargs):
            remotes = {
                f"https://github.com/{TARGET}.git": self.repo.as_uri(),
                f"https://github.com/{FORK}.git": self.fork.as_uri(),
            }
            if not any(arg in remotes for arg in args):
                return run(repo, *args, **kwargs)
            self.assertEqual(repo.env["GIT_ALLOW_PROTOCOL"], "https")
            credential = "credential.helper=!gh auth git-credential"
            self.assertIn(credential, args)
            local = GitRepository(repo.path, env={**repo.env, "GIT_ALLOW_PROTOCOL": "file"})
            return run(local, *(remotes.get(arg, arg) for arg in args), **kwargs)

        with (
            patch.object(GitRepository, "run", local_git),
            patch.object(GitHub, "api", side_effect=self.api),
            patch("builtins.input", side_effect=[response] if response is not None else AssertionError("Unexpected approval")),
        ):
            return invoke("publish", str(self.bundle), *extra)

    def test_approval_publishes_once_and_rerun_returns_existing_url(self):
        code, output, review = self.publish("publish")
        self.assertEqual(code, 0, review)
        self.assertEqual(json.loads(output), {"status": "published", "url": PULL_URL, "draft": True})
        self.assertIn(f"Target: {TARGET}:main", review)
        self.assertIn(f"Push branch: {FORK}:openremediate/", review)
        self.assertIn("Saved validation report:", review)
        self.assertIn("-export const greeting = 'hello';", review)
        self.assertIn("+export const greeting = 'Welcome!';", review)
        self.assertEqual(self.git(self.repo, "rev-parse", "HEAD"), self.base)

        self.call_log.clear()
        code, output, error = self.publish(None)
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(output), {"status": "existing", "url": PULL_URL, "draft": True})
        self.assertTrue(all(payload is None for _, _, payload in self.call_log))

    def test_older_bundle_shows_unavailable_verification_in_pr(self):
        bundle = ValidationBundle.read(self.bundle)
        bundle.record["validation"].pop("verification")
        body = BundlePublisher.body(bundle, "<!-- test -->")
        self.assertIn("Semgrep verification `unavailable`", body)

    def test_cancelling_leaves_github_unchanged(self):
        code, output, review = self.publish("no")
        self.assertEqual(code, 1, review)
        self.assertEqual(json.loads(output)["status"], "cancelled")
        self.assertFalse(self.fork.exists())
        self.assertFalse(self.pulls)
        self.assertTrue(all(payload is None for _, _, payload in self.call_log))

    def test_retry_reuses_branch_if_creating_pr_failed(self):
        self.create_error = GitHubError("gh: Server error (HTTP 500)")
        code, _, error = self.publish("publish")
        self.assertEqual(code, 2, error)
        refs = self.git(self.fork, "for-each-ref", "--format=%(objectname) %(refname)", "refs/heads/openremediate")
        self.assertTrue(refs)
        self.create_error = None

        code, output, review = self.publish("publish")
        self.assertEqual(code, 0, review)
        self.assertEqual(json.loads(output)["url"], PULL_URL)
        self.assertEqual(self.git(
            self.fork, "for-each-ref", "--format=%(objectname) %(refname)", "refs/heads/openremediate",
        ), refs)

    def test_divergent_upstream_base_leaves_github_unchanged(self):
        self.branch_tip = "1" * 40
        code, output, error = self.publish("publish")
        self.assertEqual((code, output), (2, ""))
        self.assertIn("not an ancestor", error)
        self.assertFalse(self.fork.exists())

    def test_retry_refuses_to_replace_a_different_branch(self):
        self.create_error = GitHubError("gh: Server error (HTTP 500)")
        code, _, error = self.publish("publish")
        self.assertEqual(code, 2, error)
        ref = self.git(self.fork, "for-each-ref", "--format=%(refname)", "refs/heads/openremediate")
        self.git(self.fork, "update-ref", ref, self.base)
        self.create_error = None

        code, output, error = self.publish("publish")
        self.assertEqual((code, output), (2, ""))
        self.assertIn("exists with different contents", error)
        self.assertFalse(self.pulls)
        self.assertEqual(self.git(self.fork, "rev-parse", ref), self.base)

    def test_push_works_when_existing_fork_is_behind(self):
        self.git(self.repo, "clone", "-q", "--bare", "--", str(self.repo), str(self.fork))
        (self.repo / "readme.txt").write_text("An upstream commit newer than the fork.\n")
        self.git(self.repo, "add", "readme.txt")
        self.git(
            self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Advance upstream",
        )
        self.base = self.branch_tip = self.git(self.repo, "rev-parse", "HEAD")
        self.bundle.unlink()
        self.write_bundle()

        code, output, review = self.publish("publish")
        self.assertEqual(code, 0, review)
        self.assertEqual(json.loads(output)["url"], PULL_URL)
        ref = self.git(self.fork, "for-each-ref", "--format=%(refname)", "refs/heads/openremediate")
        self.assertEqual(self.git(self.fork, "rev-parse", f"{ref}^"), self.base)
