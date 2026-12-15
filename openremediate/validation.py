import argparse
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

from .analyzers import AnalyzerRecipes
from .repository import GitRepository
from .rescan import FindingRescan
from .verification import verification_verdict


MAX_CHECK_OUTPUT_BYTES = 4096
CHECK_TIMEOUT = 60


def check_result(status, **details):
    return {"status": status, "exit_code": None, **details}


class BehaviorCheck:
    """Run the same contributor-selected command in each checkout."""

    def __init__(self, command, env):
        self.command = command
        self.env = env

    def run(self, checkout):
        with TemporaryFile() as stdout, TemporaryFile() as stderr:
            try:
                result = subprocess.run(
                    self.command, cwd=checkout, env=self.env, stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr, timeout=CHECK_TIMEOUT,
                )
                outcome = check_result("passed" if result.returncode == 0 else "failed", exit_code=result.returncode)
            except subprocess.TimeoutExpired:
                outcome = check_result("timed_out", reason=f"Check exceeded {CHECK_TIMEOUT} seconds.")
            except OSError as error:
                outcome = check_result("error", reason=str(error))
            for name, output in (("stdout", stdout), ("stderr", stderr)):
                output.seek(0)
                raw = output.read(MAX_CHECK_OUTPUT_BYTES + 1)
                outcome[name] = raw[:MAX_CHECK_OUTPUT_BYTES].decode("utf-8", errors="replace")
                outcome[f"{name}_truncated"] = len(raw) > MAX_CHECK_OUTPUT_BYTES
            return outcome


class ValidationService:
    """Replay a proposal and collect independent checks at its base revision."""

    def __init__(self, checkout):
        self.checkout = checkout.resolve()
        # Use the committed files and keep caller Git configuration out of temporary checkouts.
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C",
        )
        self.rescan = FindingRescan(self.env)

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("checkout", type=Path)
        parser.add_argument("proposal", type=Path, help="Saved proposal JSON")
        parser.add_argument("--bundle", type=Path, help="Export a new validation bundle")
        analyzer = parser.add_mutually_exclusive_group()
        analyzer.add_argument("--verify-analyzer", choices=AnalyzerRecipes.profiles, help="Rerun a pinned analyzer profile")
        analyzer.add_argument(
            "--verify-ruff", action="store_const", const="ruff", dest="verify_analyzer",
            help="Alias for --verify-analyzer ruff",
        )
        parser.add_argument(
            "--check", nargs=argparse.REMAINDER, default=None, metavar="COMMAND",
            help="Trusted check executable and arguments, relative to each disposable checkout",
        )

    def _disposable_checkout(self, parent, source, name, revision):
        GitRepository(parent, env=self.env, timeout=60).output(
            "clone", "--quiet", "--shared", "--no-checkout", "--template=",
            "--config", "core.hooksPath=/dev/null", "--", str(source), name,
        )
        checkout = GitRepository(parent / name, env=self.env, timeout=60)
        checkout.output("remote", "remove", "origin")
        checkout.output("checkout", "--quiet", "--detach", revision)
        return checkout

    @staticmethod
    def _apply_patch(repository, diff):
        try:
            diff.apply(repository)
        except (ValueError, subprocess.TimeoutExpired) as error:
            return {"status": "failed", "diagnostic": str(error)}
        return {"status": "applied"}

    def validate(self, proposal, command, *, analyzer_recipe=None):
        revision = proposal.base_commit
        diff = proposal.diff
        analyzer_finding = proposal.record.get("analyzer_finding")
        if analyzer_finding is not None and (
            analyzer_finding["commit_sha"] != revision or analyzer_finding["path"] != diff.path
        ):
            raise ValueError("Imported analyzer finding must match the proposal's base commit and file.")
        scan_finding = proposal.record.get("scan_finding") if analyzer_finding is None else None
        analyzer = None
        if analyzer_recipe is not None:
            analyzer = AnalyzerRecipes.resolve(analyzer_recipe, analyzer_finding, diff.path, self.env)
        source = GitRepository(self.checkout, env=self.env, timeout=60).root()
        repository = GitRepository(source, env=self.env, timeout=60)
        resolved = repository.run("rev-parse", "--verify", f"{revision}^{{commit}}")
        check = BehaviorCheck(command, self.env) if command is not None else None
        if resolved.returncode or resolved.stdout.strip() != revision:
            raise ValueError(f"Base commit {revision} is unavailable in the supplied checkout.")

        with TemporaryDirectory(prefix="openremediate-validate-") as directory:
            parent = Path(directory)
            patched = self._disposable_checkout(parent, source, "patched", revision)
            application = self._apply_patch(patched, diff)
            applied = application["status"] == "applied"
            base = None
            if check is not None or scan_finding is not None or analyzer is not None:
                base = self._disposable_checkout(parent, source, "base", revision)
            actual_diff = ""
            if applied and (scan_finding is not None or analyzer is not None):
                actual_diff = patched.output(
                    "--literal-pathspecs", "diff", "--cached", "--unified=0",
                    "--no-ext-diff", "--no-textconv", "--no-renames", "--text", "--", diff.path,
                )
            if analyzer is not None:
                scanner = analyzer.run(
                    base.path, patched.path if applied else None, analyzer_finding, diff.path, actual_diff,
                )
            elif analyzer_finding is not None:
                scanner = {
                    "status": "skipped",
                    "imported_analyzer": analyzer_finding["analyzer"],
                    "reason": f"No rerun is configured for the imported {analyzer_finding['analyzer']} finding.",
                }
            else:
                scanner = self.rescan.run(
                    base.path if base else None, patched.path if applied else None, scan_finding,
                    proposal.record.get("finding_origin"), diff.path, revision, actual_diff,
                )
            if check is None:
                before = after = check_result("omitted", reason="No behavior check was supplied.")
            else:
                before = check.run(base.path)
                after = (
                    check.run(patched.path)
                    if application["status"] == "applied"
                    else check_result("skipped", reason="Patch application failed.")
                )

        report = {
            "schema_version": 1,
            "base_commit": revision,
            "diff_sha256": diff.digest(),
            "patch_application": application,
            "scanner": scanner,
            "check_command": command,
            **({"analyzer_finding": analyzer_finding} if analyzer_finding is not None else {}),
            **({"analyzer_recipe": analyzer_recipe} if analyzer_recipe is not None else {}),
            "checks": {"base": before, "patched": after},
        }
        report["verification"] = verification_verdict(report, check_required=check is not None)
        success = application["status"] == "applied" and after["status"] in {"passed", "omitted"}
        return report, 0 if success else 1
