import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from .analyzers import AnalyzerRecipes
from .bundle import ValidationBundle
from .context import ContextBuilder, ScanReport
from .dependencies import CargoAdvisoryScan
from .proposal import OllamaProvider, ProposalGenerator, SavedProposal
from .repository import GitRepository
from .rescan import SCAN_ERRORS
from .ruff import RuffRescan
from .scanner import SemgrepScanner
from .source_profile import PUBLIC_PROFILE, RULE_REVISION, SOURCE_LANGUAGES
from .validation import ValidationService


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


class PublicScan:
    """Scan a pinned public revision and record where it came from."""

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("url", help="Public HTTPS Git URL")
        parser.add_argument("--ref", default="HEAD", help="Branch, tag, or commit SHA (default: HEAD)")

    def run(self, args):
        source = PublicGitSource(args.url, args.ref)
        with TemporaryDirectory(prefix="openremediate-remote-scan-") as directory:
            repository, revision = source.fetch(Path(directory).resolve())
            report, code = self.scan_checkout(repository, revision)
        report["source"] = {"url": source.url, "ref": source.ref}
        return report, code

    @staticmethod
    def scan_checkout(repository, revision):
        tracked = sorted(filter(None, repository.output("ls-files", "-z").split("\0")))
        eligible = {path for path in tracked if Path(path).suffix.lower() in SOURCE_LANGUAGES}
        scanner = {"analyzer": "semgrep", "configuration": PUBLIC_PROFILE, "rules_revision": RULE_REVISION}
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
                    repository.path, env=repository.env, profile=PUBLIC_PROFILE,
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
        if any(Path(path).suffix.lower() == ".rs" for path in tracked):
            scanner["rust_source"] = {"status": "unsupported", "reason": "No Rust source rules in this profile."}
        report["scanner"] = scanner
        dependencies, findings = CargoAdvisoryScan().run(repository.path, tracked)
        report["dependencies"] = dependencies
        report["findings"].extend(sorted(findings, key=lambda item: (item["path"], item["package"], item["rule_id"])))
        ruff, findings = RuffRescan(repository.env).discover(repository.path, tracked)
        report["ruff"] = ruff
        report["findings"].extend(findings)
        if dependencies["status"] == "failed":
            code = 2
        return report, code


class PublicIssueRun:
    """Generate and validate a proposal for a selected finding on a public checkout."""

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("url", help="Public HTTPS Git URL")
        parser.add_argument("--ref", help="Branch, tag, or commit SHA for a contributor report (default: HEAD)")
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument("--file", help="Repository-relative file path")
        mode.add_argument("--report", type=Path, help="Saved scan-url report")
        parser.add_argument("--fingerprint", help="Selected fingerprint from the report")
        ContextBuilder.add_issue_arguments(parser)
        parser.add_argument("--provider", required=True, choices=[OllamaProvider.name])
        parser.add_argument("--model", required=True, help="Installed local Ollama model tag")
        parser.add_argument("--output-dir", required=True, type=Path, help="New directory for saved artifacts")
        parser.add_argument("--check", nargs=argparse.REMAINDER, help="Trusted behavior check executable and arguments")

    @staticmethod
    def _select_source(args):
        if args.report is None:
            if args.fingerprint is not None:
                raise ValueError("--fingerprint requires --report.")
            if any(value is None for value in (args.start_line, args.end_line, args.description)):
                raise ValueError("--file requires --start-line, --end-line, and --description.")
            ref = args.ref if args.ref is not None else "HEAD"
            return PublicGitSource(args.url, ref), ref, None

        if any(value is not None for value in (args.ref, args.start_line, args.end_line, args.description)):
            raise ValueError("--ref, line range, and description are only accepted with --file.")
        report = ScanReport.read(args.report)
        selection = report.select(args.fingerprint)
        recorded = report.record.get("source")
        if not isinstance(recorded, dict) or recorded.get("url") != args.url:
            raise ValueError("Use a scan-url report from the same HTTPS Git URL.")
        if not isinstance(recorded.get("ref"), str) or not recorded["ref"]:
            raise ValueError("Scan report has no requested Git ref.")
        return PublicGitSource(args.url, selection[0]["commit_sha"]), recorded["ref"], selection

    def run(self, args):
        if args.check == []:
            raise ValueError("--check requires an executable and optional arguments.")
        source, requested_ref, selection = self._select_source(args)
        output = args.output_dir.resolve()
        if os.path.lexists(args.output_dir):
            raise ValueError(f"Output directory already exists: {args.output_dir}")
        generator = ProposalGenerator(OllamaProvider(args.model))
        with TemporaryDirectory(prefix="openremediate-remote-") as directory:
            workspace = Path(directory).resolve()
            repository, revision = source.fetch(workspace)
            if selection is not None and revision != source.ref:
                raise ValueError("Fetched checkout does not match the report's pinned revision.")
            context = ContextBuilder(repository.path, env=repository.env).build(args, selection=selection)
            if context["revision"] != revision:
                raise ValueError("Fetched checkout does not match the pinned revision.")
            context_path = workspace / "context.json"
            context_path.write_text(json.dumps(context), encoding="utf-8")
            record = generator.generate(context_path)
            record["source"] = {"url": source.url, "ref": requested_ref}
            proposal = SavedProposal(record)

            output.mkdir(mode=0o700)
            proposal_path = output / "proposal.json"
            proposal_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            report = {"schema_version": 1, "base_commit": revision, "proposal": str(proposal_path)}
            if record["manual_review"] is not None:
                return {**report, "status": "manual_review", "reason": record["manual_review"]}, 0

            imported = record.get("analyzer_finding")
            recipe = (
                AnalyzerRecipes.profile(imported["analyzer"]).recipe(imported, proposal.diff.path)
                if imported is not None else None
            )
            validation, code = ValidationService(repository.path).validate(proposal, args.check, analyzer_recipe=recipe)
            bundle_path = output / "validation-bundle.json"
            ValidationBundle.from_validation(proposal, validation).write(bundle_path)
            return {
                **report,
                "status": "validated" if code == 0 else "validation_failed",
                "bundle": str(bundle_path),
                "validation": validation,
            }, code
