import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .proposal import SavedProposal
from .validation import ValidationService
from .verification import verification_verdict


MAX_BUNDLE_BYTES = 1024 * 1024


class ValidationBundle:
    """A saved proposal and its validation evidence."""

    def __init__(self, record):
        self.record = record

    @classmethod
    def from_validation(cls, proposal, report):
        return cls({
            "schema_version": 1,
            "base_commit": report["base_commit"],
            "diff_sha256": report["diff_sha256"],
            "proposal": proposal.record,
            "validation": report,
        })

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("checkout", type=Path)
        parser.add_argument("bundle", type=Path, help="Exported validation bundle")
        parser.add_argument("--run-check", action="store_true", help="Run the recorded behavior check")

    def write(self, path):
        encoded = (json.dumps(self.record, indent=2) + "\n").encode("utf-8")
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

    @classmethod
    def read(cls, path):
        with path.open("rb") as bundle_file:
            raw = bundle_file.read(MAX_BUNDLE_BYTES + 1)
        if len(raw) > MAX_BUNDLE_BYTES:
            raise ValueError("Validation bundle exceeds the 1 MiB limit.")
        return cls(json.loads(raw))

    def verify(self):
        bundle = self.record
        if bundle["schema_version"] != 1 or bundle["validation"]["schema_version"] != 1:
            raise ValueError("Expected validation bundle and report schema_version 1.")
        proposal = SavedProposal(bundle["proposal"])
        recorded = bundle["validation"]
        if proposal.base_commit != bundle["base_commit"] or recorded["base_commit"] != bundle["base_commit"]:
            raise ValueError("Bundle base commit does not match the saved proposal and validation report.")
        diff = proposal.diff
        digest = bundle["diff_sha256"]
        if digest != diff.digest() or recorded["diff_sha256"] != digest:
            raise ValueError("Bundle diff digest does not match the saved diff and validation report.")
        if (len(diff.paths) > 1 or "files_changed" in recorded) and recorded.get("files_changed") != list(diff.paths):
            raise ValueError("Bundle file list does not match the saved diff.")
        check = recorded["check_command"]
        if check is not None and (
            not isinstance(check, list) or not check or not check[0]
            or any(not isinstance(arg, str) or "\0" in arg for arg in check)
        ):
            raise ValueError("Recorded behavior check must be an executable and an argument list.")
        if proposal.record.get("finding_origin") == "ollama_review":
            if (recorded.get("verification_basis") != "behavior"
                    or recorded.get("review_finding") != proposal.record.get("review_finding")):
                raise ValueError("Bundle review evidence does not match the saved proposal.")
            if recorded.get("verification", {}).get("status") == "verified" and (
                check is None or verification_verdict(recorded, check_required=True)["status"] != "verified"
            ):
                raise ValueError("Bundle behavior verdict does not match the recorded check outcomes.")
        return proposal, check

    @property
    def recorded_verification(self):
        return self.record["validation"].get("verification", {
            "status": "unavailable",
            "reasons": ["This bundle was saved before Semgrep verification verdicts were recorded."],
        })

    def replay(self, checkout, *, run_check=False):
        proposal, recorded_check = self.verify()
        report, code = ValidationService(checkout).validate(proposal, recorded_check if run_check else None)
        report["recorded_check_command"] = recorded_check
        if recorded_check is not None and not run_check:
            report["checks"] = {
                side: {
                    "status": "skipped",
                    "exit_code": None,
                    "reason": "Review the recorded check command and pass --run-check to execute it.",
                }
                for side in report["checks"]
            }
        report["verification"] = verification_verdict(report, check_required=recorded_check is not None)
        report["recorded_verification"] = self.recorded_verification
        return report, code
