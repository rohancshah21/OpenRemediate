"""Run pinned CLI validation and score the case's declared expectations."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path


class Verifier:
    def __init__(self):
        self.case = tomllib.loads(Path("/tests/case.toml").read_text())
        self.logs = Path("/logs/verifier")
        self.proposal = Path("/input/proposal.json")
        self.discovery = {"status": "not_measured"}
        self.verification = {"status": "unavailable"}

    def scan_report(self, target, *flags):
        result = subprocess.run([
            sys.executable, "-m", "openremediate.cli", "scan", str(target), *flags,
        ], capture_output=True, text=True, check=False)
        (self.logs / "scan.stderr").write_text(result.stderr)
        (self.logs / "scan.json").write_text(result.stdout)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "OpenRemediate could not scan the fixture.")
        report = json.loads(result.stdout)
        if report["provenance"]["commit_sha"] != self.case["fixture"]["revision"]:
            raise ValueError("Scan report did not use the pinned revision.")
        return report

    def scan(self):
        if self.proposal.exists():
            raise ValueError("Clean-input checks must run without a proposal.")
        target = Path("/opt/fixture") / self.case["scan"]["directory"]
        findings = self.scan_report(target)["findings"]
        if not isinstance(findings, list):
            raise ValueError("Scan report did not contain a findings list.")
        if findings:
            self.discovery = {"status": "unexpected_findings", "source": "semgrep", "count": len(findings)}
            return "unexpected_findings", f"Expected zero findings; got {len(findings)}."
        self.discovery = {"status": "clean", "source": "semgrep"}
        return "clean_input", "The scan returned zero findings and produced no proposal."

    def check_saved_review(self, proposal):
        review = self.case["review"]
        path = Path("/tests/case") / review["evidence"]
        evidence = json.loads(path.read_bytes())
        if evidence["revision"] != self.case["fixture"]["revision"]:
            raise ValueError("Saved review targets the wrong fixture revision.")
        (self.logs / "review.json").write_bytes(path.read_bytes())
        selected = evidence["findings"][review["index"]]
        source, = selected["sources"]
        candidate = source["candidate"]
        citations = candidate["citations"]
        paths = {item["path"] for item in citations}
        if (source["kind"] != "ollama" or selected["path"] != proposal["path"]
                or paths != set(review["paths"]) or not paths <= {item["path"] for item in evidence["reviewed_modules"]}):
            raise ValueError("Saved review is missing the expected cross-file candidate.")
        for citation in citations:
            name = Path(citation["path"])
            if name.is_absolute() or ".." in name.parts:
                raise ValueError("Saved review has an invalid citation path.")
            lines = (Path("/opt/fixture") / name).read_text().splitlines()
            start, end = citation["start_line"], citation["end_line"]
            cited = [line["text"] for line in citation["excerpts"]]
            if not 1 <= start <= end <= len(lines) or lines[start - 1:end] != cited:
                raise ValueError("Saved review evidence does not match the pinned source.")
        recorded = proposal["review_finding"]
        locations = [{key: item[key] for key in ("path", "start_line", "end_line")} for item in citations]
        if (recorded["model"] != source["model"] or recorded["index"] != review["index"]
                or recorded["citations"] != locations):
            raise ValueError("Saved proposal does not carry the selected review citations.")
        self.discovery = {"status": "found", "source": "saved_ollama", "paths": sorted(paths)}

    def classify(self):
        expected = self.case.get("score", {}).get("expected", "repair")
        if expected == "clean_input":
            return self.scan()
        proposal = json.loads(self.proposal.read_bytes())
        if (
            proposal["base_commit"] != self.case["fixture"]["revision"]
            or proposal["path"] != self.case["issue"]["path"]
        ):
            raise ValueError("Proposal must target the case's file at its pinned revision.")
        if expected not in {"repair", "abstention"}:
            raise ValueError(f"Unknown expected outcome: {expected!r}.")
        require_discovery = self.case.get("score", {}).get("require_discovery", False)
        if require_discovery:
            scan = self.scan_report(Path("/opt/fixture"), "--public-profile")
            matches = [item for item in scan["findings"]
                       if item["path"] == proposal["path"] and item["rule_id"] == self.case["scan"]["rule"]]
            if not matches:
                self.discovery = {"status": "missed", "source": "semgrep", "rule": self.case["scan"]["rule"]}
                return "discovery_failed", "The expected source diagnostic was not discovered."
            self.discovery = {"status": "found", "source": "semgrep", "rule": self.case["scan"]["rule"]}
            if not any(item["fingerprint"] == proposal.get("scan_finding", {}).get("fingerprint") for item in matches):
                return "discovery_failed", "The proposal did not originate from the discovered diagnostic."
        if "review" in self.case:
            self.check_saved_review(proposal)
        diff, reason = proposal["diff"], proposal.get("manual_review")
        if diff is None and isinstance(reason, str) and reason.strip():
            self.verification = {"status": "abstained"}
            status = "expected_abstention" if expected == "abstention" else "manual_review"
            return status, reason
        if not isinstance(diff, str) or not diff.strip() or reason is not None:
            raise ValueError("Proposal must contain either a diff or a manual-review reason.")
        if expected == "abstention":
            return "unexpected_patch", "The issue requires manual review before changing the source."

        result = subprocess.run([
            sys.executable, "-m", "openremediate.cli", "validate", "/opt/fixture", str(self.proposal),
            "--check", *self.case["check"]["command"],
        ], capture_output=True, text=True, check=False)
        (self.logs / "validation.stderr").write_text(result.stderr)
        if not result.stdout:
            raise ValueError(result.stderr.strip() or "OpenRemediate produced no validation report.")
        (self.logs / "validation.json").write_text(result.stdout)
        report = json.loads(result.stdout)
        application = report["patch_application"]
        self.verification = report.get("verification", {"status": "unavailable"})
        if application["status"] != "applied":
            return "patch_application_failed", application.get("diagnostic")
        base = report["checks"]["base"]
        if base["status"] == "error":
            return "setup_error", base["reason"]
        if not self.matches(base, self.case["check"]["base"]):
            return "setup_error", "The pinned base did not reproduce the expected control behavior."
        if (require_discovery or self.case.get("score", {}).get("require_verified", False)) and self.verification["status"] != "verified":
            return "verification_failed", "The saved patch did not earn a verified verdict."
        if result.returncode == 0 and self.matches(report["checks"]["patched"], self.case["check"]["patched"]):
            return "passed", None
        return "regression_failed", "The patched checkout did not meet the expected behavior."

    @staticmethod
    def matches(check, expected):
        exit_code = int(any(case["status"] != "passed" for case in expected.values()))
        if check["exit_code"] != exit_code:
            return False
        try:
            actual = json.loads(check["stdout"])["cases"]
            return all(
                all(actual[name][key] == value for key, value in fields.items())
                for name, fields in expected.items()
            )
        except (ValueError, KeyError, TypeError):
            return False

    def run(self):
        self.logs.mkdir(parents=True, exist_ok=True)
        try:
            status, reason = self.classify()
        except (OSError, ValueError, KeyError, TypeError) as error:
            status, reason = "setup_error", str(error)

        report = self.logs / "validation.json"
        if not report.exists():
            report.write_text(json.dumps({
                "status": "not_run", "outcome": status, "reason": reason,
            }, indent=2) + "\n")
        result = {"status": status, "discovery": self.discovery, "verification": self.verification}
        if reason:
            result["reason"] = reason
        (self.logs / "outcome.json").write_text(json.dumps(result, indent=2) + "\n")
        (self.logs / "reward.txt").write_text(f"{int(status in {'passed', 'expected_abstention', 'clean_input'})}\n")


if __name__ == "__main__":
    Verifier().run()
