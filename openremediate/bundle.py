import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .context import bounded_text
from .proposal import MAX_DIFF_CHARS
from .validation import diff_digest, proposal_base, read_proposal, validate


MAX_BUNDLE_BYTES = 1024 * 1024


def add_replay_arguments(parser):
    parser.add_argument("checkout", type=Path)
    parser.add_argument("bundle", type=Path, help="Exported validation bundle")
    parser.add_argument("--run-check", action="store_true", help="Run the recorded behavior check")


def write_bundle(path, proposal, report):
    bundle = {
        "schema_version": 1,
        "base_commit": report["base_commit"],
        "diff_sha256": report["diff_sha256"],
        "proposal": proposal,
        "validation": report,
    }
    encoded = (json.dumps(bundle, indent=2) + "\n").encode("utf-8")
    if len(encoded) > MAX_BUNDLE_BYTES:
        raise ValueError("Validation bundle exceeds the 1 MiB limit.")
    # Publish the complete file without replacing any existing file.
    with NamedTemporaryFile(dir=path.parent, prefix=".openremediate-", delete=False) as temporary:
        staged = Path(temporary.name)
        try:
            temporary.write(encoded)
            temporary.close()
            os.link(staged, path)
        finally:
            staged.unlink()


def validate_command(args):
    if args.check == []:
        raise ValueError("--check requires an executable and optional arguments.")
    if args.bundle is not None and os.path.lexists(args.bundle):
        raise ValueError(f"Bundle destination already exists: {args.bundle}")
    proposal = read_proposal(args.proposal)
    report, code = validate(args.checkout, proposal, args.check)
    if args.bundle is not None:
        write_bundle(args.bundle, proposal, report)
    return report, code


def read_bundle(path):
    with path.open("rb") as bundle_file:
        raw = bundle_file.read(MAX_BUNDLE_BYTES + 1)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError("Validation bundle exceeds the 1 MiB limit.")
    bundle = json.loads(raw)
    if bundle["schema_version"] != 1 or bundle["validation"]["schema_version"] != 1:
        raise ValueError("Expected validation bundle and report schema_version 1.")
    proposal = bundle["proposal"]
    recorded = bundle["validation"]
    if proposal_base(proposal) != bundle["base_commit"] or recorded["base_commit"] != bundle["base_commit"]:
        raise ValueError("Bundle base commit does not match the saved proposal and validation report.")
    diff = bounded_text(proposal["diff"], "Saved diff", MAX_DIFF_CHARS)
    digest = bundle["diff_sha256"]
    if digest != diff_digest(diff) or recorded["diff_sha256"] != digest:
        raise ValueError("Bundle diff digest does not match the saved diff and validation report.")
    check = recorded["check_command"]
    if check is not None and (
        not isinstance(check, list) or not check or not check[0]
        or any(not isinstance(arg, str) or "\0" in arg for arg in check)
    ):
        raise ValueError("Recorded behavior check must be an executable and an argument list.")
    return proposal, check


def replay(args):
    proposal, recorded_check = read_bundle(args.bundle)
    report, code = validate(args.checkout, proposal, recorded_check if args.run_check else None)
    report["recorded_check_command"] = recorded_check
    if recorded_check is not None and not args.run_check:
        report["checks"] = {
            side: {
                "status": "skipped",
                "exit_code": None,
                "reason": "Review the recorded check command and pass --run-check to execute it.",
            }
            for side in report["checks"]
        }
    return report, code
