import argparse
import json
import os
import re
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from openremediate.analysis.rescan import SCAN_ERRORS
from openremediate.analysis.scanner import SemgrepScanner
from openremediate.analysis.source_profile import PUBLIC_PROFILE
from openremediate.findings.context import ContextBuilder, ScanReport, bounded_text
from openremediate.findings.issue_location import IssueLocator, issue_description
from openremediate.findings.review import FunctionalReview, PythonReview
from openremediate.repair.bundle import ValidationBundle
from openremediate.repair.proposal import (
    OllamaProvider,
    ProposalGenerator,
    SavedProposal,
)
from openremediate.repair.validation import ValidationService
from openremediate.repository import GitRepository
from openremediate.scope import is_python_source, python_path


class PublicGitSource:
    """Fetch a single anonymously accessible HTTPS revision."""

    def __init__(self, url, ref):
        address = urlsplit(url)
        if (
            address.scheme != "https" or not address.hostname or not address.path.strip("/")
            or address.username is not None or address.password is not None
            or address.query or address.fragment or any(char.isspace() for char in url)
        ):
            raise ValueError("Expected a public HTTPS Git URL without credentials, query, or fragment.")
        if not ref or ref.startswith(("-", "+")):
            raise ValueError(f"Invalid Git ref: {ref!r}")
        self.url = url
        self.ref = ref

    def fetch(self, workspace):
        # Isolate Git settings, credential helpers, and the user's netrc.
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith("GIT_") and key != "NETRC"
        }
        env.update(
            HOME=str(workspace), XDG_CONFIG_HOME=str(workspace),
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https", LC_ALL="C",
        )
        checkout = workspace / "checkout"
        checkout.mkdir()
        repository = GitRepository(checkout, env=env, timeout=120)
        if repository.run("check-ref-format", "--allow-onelevel", self.ref).returncode:
            raise ValueError(f"Invalid Git ref: {self.ref!r}")
        repository.output("init", "--quiet", "--template=")
        fetched = repository.run(
            "-c", "http.followRedirects=false", "fetch", "--quiet",
            "--no-tags", "--no-recurse-submodules", "--depth=1", "--", self.url, self.ref,
        )
        if fetched.returncode:
            raise ValueError(f"Cannot fetch Git ref {self.ref!r}: {repository.error(fetched)}")
        revision = repository.output("rev-parse", "--verify", "FETCH_HEAD^{commit}")
        repository.output("checkout", "--quiet", "--detach", revision)
        return repository, revision


class ReviewCommand(PythonReview):
    """Accept pinned HTTPS sources for Python API behavior review."""

    def run(self, args):
        if "://" not in args.checkout:
            return super().run(args)
        if args.report or args.structured_context or args.check_evidence:
            raise ValueError("--report, --structured-context and --check-evidence require a local checkout.")
        if args.revision is not None and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", args.revision):
            raise ValueError("--revision requires a full Git commit SHA.")
        source = PublicGitSource(args.checkout, args.revision or "HEAD")
        with TemporaryDirectory(prefix="openremediate-api-review-") as directory:
            repository, revision = source.fetch(Path(directory).resolve())
            if args.revision and revision != args.revision:
                raise ValueError("Fetched checkout does not match the pinned revision.")
            review, code = FunctionalReview().review_checkout(
                repository, revision, args.model or "qwen2.5-coder:7b", args.max_modules,
                focused_limit=12, decision_criteria=True, compact_source=True, documented=True,
            )
        return {
            "schema_version": 2, "source": {"url": source.url, "ref": source.ref},
            "provenance": {"commit_sha": revision, "working_tree": "clean"},
            "findings": [], "scanner": {"status": "skipped", "reason": "Python API correctness review."},
            "review": review,
        }, code


class PublicScan:
    """Scan a pinned public revision and record where it came from."""

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("url", help="Public HTTPS Git URL")
        parser.add_argument("--ref", default="HEAD", help="Branch, tag, or commit SHA (default: HEAD)")
        parser.add_argument("--model", help="Also review committed Python source with this local Ollama model")
        PythonReview.add_layout_arguments(parser, "Prioritize behavior and focused excerpts (default with --model)")
        parser.add_argument("--max-modules", type=int, choices=range(1, 33), metavar="1-32")

    def run(self, args):
        if args.max_modules is not None and args.model is None:
            raise ValueError("--max-modules requires --model.")
        if (args.structured_context or args.focused_context or args.check_evidence) and args.model is None:
            raise ValueError("Review options require --model.")
        source = PublicGitSource(args.url, args.ref)
        with TemporaryDirectory(prefix="openremediate-remote-scan-") as directory:
            repository, revision = source.fetch(Path(directory).resolve())
            report, code = self.scan_checkout(repository, revision)
            if args.model is not None:
                focused = not args.structured_context
                review, review_code = PythonReview().review_checkout(
                    repository, revision, args.model, args.max_modules or 12,
                    scan=ScanReport(report) if code == 0 else None, structured=args.structured_context, evidence=args.check_evidence,
                    focused_limit=12 if focused else None, decision_criteria=focused, compact_source=focused,
                    compare_abstentions=focused, documented=focused,
                )
                report["review"] = review
                code = code or review_code
        report["source"] = {"url": source.url, "ref": source.ref}
        return report, code

    @staticmethod
    def scan_checkout(repository, revision):
        tracked = sorted(filter(None, repository.output("ls-files", "-z").split("\0")))
        eligible = {path for path in tracked if is_python_source(path)}
        scanner = {"analyzer": "semgrep", "configuration": PUBLIC_PROFILE}
        report = {
            "schema_version": 2,
            "provenance": {"commit_sha": revision, "working_tree": "clean", "source_profile": PUBLIC_PROFILE},
            "findings": [],
        }
        status = "unsupported"
        scanned = []
        code = 0
        if eligible:
            try:
                provenance, findings = SemgrepScanner(
                    repository.path, env=repository.env,
                ).scan_files()
                scanned = provenance.pop("files_scanned", [])
                report["provenance"].update(provenance)
                report["findings"] = [{**item, "analyzer": "semgrep"} for item in findings]
                status = "completed" if scanned else "skipped"
            except SCAN_ERRORS as error:
                scanner["diagnostic"] = str(error)
                status, code = "failed", 2
        scanned_set = set(scanned)
        scanner.update(
            status=status, files_scanned=scanned,
            skipped_scope=[
                {"path": path, "reason": "not_scanned" if path in eligible else "unsupported_file"}
                for path in tracked if path not in scanned_set
            ],
        )
        report["scanner"] = scanner
        return report, code


class PublicIssueRun:
    """Generate and validate a proposal for a selected finding on a public checkout."""

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("url", help="Public HTTPS Git URL")
        parser.add_argument("--ref", help="Branch, tag, or commit SHA for a contributor report (default: HEAD)")
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--file", help="Repository-relative file path")
        mode.add_argument("--report", type=Path, help="Saved scan-url report")
        mode.add_argument("--issue", help="Public GitHub issue URL in this repository")
        mode.add_argument("--review-report", type=Path, help="Saved scan-url report with local model review")
        parser.add_argument("--finding-index", type=int, help="Zero-based index in review.findings")
        parser.add_argument("--fingerprint", help="Selected fingerprint from the report")
        ContextBuilder.add_issue_arguments(parser)
        ProposalGenerator.add_provider_arguments(parser)
        parser.add_argument("--output-dir", required=True, type=Path, help="New directory for saved artifacts")
        parser.add_argument(
            "--check", nargs=argparse.REMAINDER,
            help="Trusted behavior check. A failed single-file repair may retry once and rerun this check.",
        )

    @staticmethod
    def _select_source(args):
        if args.review_report is not None:
            if any(value is not None for value in (
                args.ref, args.fingerprint, args.description, args.start_line, args.end_line,
            )):
                raise ValueError("--review-report takes its revision and location from the selected finding.")
            report = ScanReport.read(args.review_report).record
            if "review" not in report:
                raise ValueError("Use a scan-url report produced with --model.")
            revision, _, _ = ContextBuilder.review_selection(report["review"], args.finding_index)
            if report["provenance"]["commit_sha"] != revision:
                raise ValueError("The review revision differs from the pinned scan revision.")
            ref = PublicIssueRun._reported_ref(report, args.url)
            return PublicGitSource(args.url, revision), ref, None

        if args.finding_index is not None:
            raise ValueError("--finding-index requires --review-report.")
        if args.report is None:
            return PublicIssueRun._contributor_source(args)

        if any(value is not None for value in (args.ref, args.start_line, args.end_line, args.description)):
            raise ValueError("--ref, line range, and description are only accepted with --file.")
        report = ScanReport.read(args.report)
        selection = report.select(args.fingerprint)
        if (selection[0].get("working_tree") != "clean"
                or report.record.get("scanner", {}).get("status") == "failed"):
            raise ValueError("Select a finding from a successful scan of the clean, pinned checkout.")
        ref = PublicIssueRun._reported_ref(report.record, args.url)
        return PublicGitSource(args.url, selection[0]["commit_sha"]), ref, selection

    @staticmethod
    def _contributor_source(args):
        if args.fingerprint is not None:
            raise ValueError("--fingerprint requires --report.")
        if args.file is not None:
            if any(value is None for value in (args.start_line, args.end_line, args.description)):
                raise ValueError("--file requires --start-line, --end-line, and --description.")
            python_path(args.file)
        elif args.start_line is not None or args.end_line is not None:
            raise ValueError("--start-line and --end-line require --file.")
        elif (args.issue is None) == (args.description is None):
            raise ValueError("Supply either --issue or --description to locate the source.")
        ref = args.ref if args.ref is not None else "HEAD"
        return PublicGitSource(args.url, ref), ref, None

    @staticmethod
    def _reported_ref(report, url):
        recorded = report.get("source")
        if not isinstance(recorded, dict) or recorded.get("url") != url:
            raise ValueError("Use a scan-url report from the same HTTPS Git URL.")
        if not isinstance(recorded.get("ref"), str) or not recorded["ref"]:
            raise ValueError("Scan report has no requested Git ref.")
        return recorded["ref"]

    @staticmethod
    def _retry_feedback(record, report):
        """Only retry a reproducible check failure. Never forward logs or check commands."""
        if record.get("retry") or record.get("additional_paths") or not report["check_command"]:
            return None
        checks = report["checks"]
        if any(checks[side]["status"] != "failed" or checks[side]["exit_code"] != 1
               for side in ("base", "patched")):
            return None
        stderr = checks["patched"].get("stderr", "")
        kinds = ("TypeError", "ValueError", "OverflowError", "AssertionError", "NameError", "AttributeError")
        kind = next((k for k in kinds if any(line.startswith(k + ":") or line == k
                                             for line in stderr.splitlines())), None)
        reason = "The approved behavior check failed before and after the change."
        if kind:
            reason += f" The patched version raised {kind}."
        added = [row[1:] for row in record["diff"].splitlines()[2:] if row.startswith("+")]
        return {"reason": reason, "previous": "\n".join(added)[:500]}

    @staticmethod
    def _retry_proposal(generate, feedback, record, report):
        """Keep the first proposal unless the retry produces a different patch."""
        try:
            revised = generate(feedback=feedback)
        except ValueError as error:
            report["retry_error"] = str(error)
            return None

        if revised["manual_review"]:
            report["retry_manual_review"] = revised["manual_review"]
            return None
        if revised["diff"] == record["diff"]:
            report["retry_error"] = "Model repeated the unsuccessful edit."
            return None
        for key in ("source", "location"):
            if key in record:
                revised[key] = record[key]
        return SavedProposal(revised)

    @staticmethod
    def _write_proposal(path, proposal):
        path.write_text(json.dumps(proposal.record, indent=2) + "\n", encoding="utf-8")

    def run(self, args):
        if args.check == []:
            raise ValueError("--check requires an executable and optional arguments.")
        source, requested_ref, selection = self._select_source(args)
        output = args.output_dir.resolve()
        if os.path.lexists(args.output_dir):
            raise ValueError(f"Output directory already exists: {args.output_dir}")
        provider = OllamaProvider(args.model)
        generator = ProposalGenerator(provider)
        description = issue_description(source.url, args.issue) if args.issue is not None else args.description
        if description is not None:
            description = bounded_text(description, "Description", 4000)
        with TemporaryDirectory(prefix="openremediate-remote-") as directory:
            workspace = Path(directory).resolve()
            repository, revision = source.fetch(workspace)
            if (selection is not None or args.review_report is not None) and revision != source.ref:
                raise ValueError("Fetched checkout does not match the report's pinned revision.")
            location = None
            context_args = args
            if selection is None and args.file is None and args.review_report is None:
                location = IssueLocator(repository, revision, provider).locate(description)
                context_args = argparse.Namespace(**vars(args))
                context_args.file = location["path"]
                context_args.start_line, context_args.end_line = location["start_line"], location["end_line"]
                context_args.description = description
            context = ContextBuilder(repository.path, env=repository.env).build(context_args, selection=selection)
            if context["revision"] != revision:
                raise ValueError("Fetched checkout does not match the pinned revision.")
            context_path = workspace / "context.json"
            context_path.write_text(json.dumps(context, ensure_ascii=False), encoding="utf-8")
            source_lines = ContextBuilder._committed_lines(repository, revision, context["finding"]["path"])
            generate = partial(generator.generate, context_path, source_lines=source_lines)
            record = generate(args.allow_file)
            record["source"] = {"url": source.url, "ref": requested_ref}
            if args.issue is not None:
                record["source"]["issue_url"] = args.issue
            if location is not None:
                record["source"]["located_at"] = location
            proposal = SavedProposal(record)

            output.mkdir(mode=0o700)
            proposal_path = output / "proposal.json"
            self._write_proposal(proposal_path, proposal)
            report = {"schema_version": 1, "base_commit": revision, "proposal": str(proposal_path)}
            if record["manual_review"] is not None:
                return {**report, "status": "manual_review", "reason": record["manual_review"]}, 0

            validator = ValidationService(repository.path)
            validation, code = validator.validate(proposal, args.check)
            feedback = self._retry_feedback(record, validation)
            if feedback:
                first = output / "first-attempt.json"
                ValidationBundle.from_validation(proposal, validation).write(first)
                report["first_attempt"] = str(first)
                revised = self._retry_proposal(generate, feedback, record, report)
                if revised is not None:
                    proposal = revised
                    validation, code = validator.validate(proposal, args.check)
                    self._write_proposal(proposal_path, proposal)
            bundle_path = output / "validation-bundle.json"
            ValidationBundle.from_validation(proposal, validation).write(bundle_path)
            return {
                **report,
                "status": "validated" if code == 0 else "validation_failed",
                "bundle": str(bundle_path),
                "validation": validation,
            }, code
