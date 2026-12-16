import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from openremediate.repair.bundle import ValidationBundle
from openremediate.findings.context import ContextBuilder
from openremediate.repair.proposal import OllamaProvider, ProposalGenerator, SavedProposal
from openremediate.workflows.publish import BundlePublisher
from openremediate.workflows.remote import PublicIssueRun, PublicScan
from openremediate.repository import GitRepository
from openremediate.findings.review import PythonReview
from openremediate.analysis.scanner import SemgrepScanner
from openremediate.findings.triage import FindingTriage
from openremediate.repair.validation import ValidationService


class OpenRemediateCLI:
    def __init__(self):
        self.parser = argparse.ArgumentParser(prog="openremediate")
        commands = self.parser.add_subparsers(dest="command", required=True)
        self.scan_parser = commands.add_parser("scan", help="Scan an authorized local directory")
        self.scan_parser.add_argument("path", type=Path)
        self.scan_parser.add_argument("--public-profile", action="store_true", help="Run the URL scan profile on a clean Git checkout")
        self.context_parser = commands.add_parser("context", help="Read committed source for a finding")
        ContextBuilder.add_arguments(self.context_parser)
        proposal = commands.add_parser("propose", help="Generate a patch proposal from saved context")
        ProposalGenerator.add_arguments(proposal)
        validation = commands.add_parser("validate", help="Replay a saved patch and behavior check")
        ValidationService.add_arguments(validation)
        replay = commands.add_parser("replay", help="Verify and rerun a saved validation bundle")
        ValidationBundle.add_arguments(replay)
        from_url = commands.add_parser("from-url", help="Propose and validate a change in a public Git repository")
        PublicIssueRun.add_arguments(from_url)
        scan_url = commands.add_parser("scan-url", help="Scan a pinned public Git checkout")
        PublicScan.add_arguments(scan_url)
        triage = commands.add_parser("triage", help="Rank discovered findings with local Ollama")
        FindingTriage.add_arguments(triage)
        review = commands.add_parser("review", help="Review committed Python source with local Ollama")
        PythonReview.add_arguments(review)
        publish = commands.add_parser("publish", help="Publish a reviewed bundle as a draft GitHub pull request")
        BundlePublisher.add_arguments(publish)

    def run(self, argv=None):
        args = self.parser.parse_args(argv)
        try:
            report, code = self._dispatch(args)
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
            print(f"{args.command.capitalize()} failed: {error}", file=sys.stderr)
            return 2

        print(json.dumps(report, indent=2, ensure_ascii=args.command != "context"))
        return code

    def _dispatch(self, args):
        if args.command == "triage":
            return FindingTriage().run(args)
        if args.command == "review":
            return PythonReview().run(args)
        if args.command == "publish":
            return BundlePublisher().run(args)
        if args.command == "scan-url":
            return PublicScan().run(args)
        if args.command == "from-url":
            return PublicIssueRun().run(args)
        if args.command == "validate":
            return self._validate(args)
        if args.command == "replay":
            return ValidationBundle.read(args.bundle).replay(args.checkout, run_check=args.run_check)
        if args.command == "propose":
            return ProposalGenerator(OllamaProvider(args.model)).generate(args.context, args.allow_file), 0

        target = args.path.resolve()
        parser = self.scan_parser if args.command == "scan" else self.context_parser
        if not target.is_dir():
            parser.error(f"expected an existing local directory: {target}")
        if args.command == "scan":
            if args.public_profile:
                repository = GitRepository(target)
                provenance = repository.provenance()
                if not provenance["commit_sha"] or provenance["working_tree"] != "clean" or target != repository.root():
                    raise ValueError("--public-profile requires a clean Git checkout root with a commit.")
                return PublicScan.scan_checkout(repository, provenance["commit_sha"])
            return SemgrepScanner(target).scan(), 0
        return ContextBuilder(target).build(args), 0

    @staticmethod
    def _validate(args):
        if args.check == []:
            raise ValueError("--check requires an executable and optional arguments.")
        if args.bundle is not None and os.path.lexists(args.bundle):
            raise ValueError(f"Bundle destination already exists: {args.bundle}")
        proposal = SavedProposal.read(args.proposal)
        report, code = ValidationService(args.checkout).validate(proposal, args.check)
        if args.bundle is not None:
            ValidationBundle.from_validation(proposal, report).write(args.bundle)
        return report, code


def main():
    return OpenRemediateCLI().run()


if __name__ == "__main__":
    sys.exit(main())
