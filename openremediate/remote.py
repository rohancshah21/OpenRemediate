import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from .bundle import ValidationBundle
from .context import ContextBuilder
from .proposal import OllamaProvider, ProposalGenerator, SavedProposal
from .repository import GitRepository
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


class PublicIssueRun:
    """Generate and validate a proposal for a contributor report on a public checkout."""

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("url", help="Public HTTPS Git URL")
        parser.add_argument("--ref", default="HEAD", help="Branch, tag, or commit SHA (default: HEAD)")
        parser.add_argument("--file", required=True, help="Repository-relative file path")
        ContextBuilder.add_issue_arguments(parser, required=True)
        parser.add_argument("--provider", required=True, choices=[OllamaProvider.name])
        parser.add_argument("--model", required=True, help="Installed local Ollama model tag")
        parser.add_argument("--output-dir", required=True, type=Path, help="New directory for saved artifacts")
        parser.set_defaults(report=None, fingerprint=None)

    def run(self, args):
        source = PublicGitSource(args.url, args.ref)
        output = args.output_dir.resolve()
        if os.path.lexists(args.output_dir):
            raise ValueError(f"Output directory already exists: {args.output_dir}")
        generator = ProposalGenerator(OllamaProvider(args.model))
        with TemporaryDirectory(prefix="openremediate-remote-") as directory:
            workspace = Path(directory).resolve()
            repository, revision = source.fetch(workspace)
            context = ContextBuilder(repository.path, env=repository.env).build(args)
            if context["revision"] != revision:
                raise ValueError("Fetched checkout does not match the pinned revision.")
            context_path = workspace / "context.json"
            context_path.write_text(json.dumps(context), encoding="utf-8")
            record = generator.generate(context_path)
            record["source"] = {"url": source.url, "ref": source.ref}
            proposal = SavedProposal(record)

            output.mkdir(mode=0o700)
            proposal_path = output / "proposal.json"
            proposal_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            report = {"schema_version": 1, "base_commit": revision, "proposal": str(proposal_path)}
            if record["manual_review"] is not None:
                return {**report, "status": "manual_review", "reason": record["manual_review"]}, 0

            validation, code = ValidationService(repository.path).validate(proposal, None)
            bundle_path = output / "validation-bundle.json"
            ValidationBundle.from_validation(proposal, validation).write(bundle_path)
            return {
                **report,
                "status": "validated" if code == 0 else "validation_failed",
                "bundle": str(bundle_path),
                "validation": validation,
            }, code
