"""Score the saved benchmark proposals and collect one summary."""

import argparse
import json
import shutil
import subprocess
import tomllib
from collections import Counter
from pathlib import Path

from harbor_eval import ROOT, EvalCase, HarborEval


class Benchmark:
    categories = {
        "passed": "passed_repairs",
        "clean_input": "clean_inputs",
        "expected_abstention": "expected_abstentions",
        "setup_error": "setup_errors",
    }

    def __init__(self, output):
        self.output = output
        self.samples = tomllib.loads((ROOT / "benchmark.toml").read_text())["samples"]

    def run(self):
        self.output.mkdir(mode=0o700)
        counts = dict.fromkeys(
            ("passed_repairs", "regressions", "clean_inputs", "expected_abstentions", "setup_errors"), 0,
        )
        unexpected_setup = False
        unexpected_outcomes = []
        results = {}
        for sample in self.samples:
            name = sample["case"]
            result = self.score_case(name, sample.get("proposal"))
            diagnostic = sample.get("expected_setup_diagnostic")
            expected_setup = (
                diagnostic is not None and result["outcome"] == "setup_error"
                and result["score"] == 0 and diagnostic in result.get("reason", "")
            )
            if diagnostic is not None:
                result["expected_setup_error"] = expected_setup
            if (diagnostic is not None or result["outcome"] == "setup_error") and not expected_setup:
                unexpected_setup = True
            expected = sample.get("expect", {})
            actual = {
                "outcome": result["outcome"],
                "discovery": result["discovery"]["status"],
                "verification": result["verification"]["status"],
            }
            mismatches = {
                key: {"expected": value, "actual": actual.get(key)}
                for key, value in expected.items() if actual.get(key) != value
            }
            if mismatches:
                result["unexpected"] = mismatches
                unexpected_outcomes.append(name)
            category = self.categories.get(result["outcome"], "regressions")
            result["category"] = category
            counts[category] += 1
            results[name] = result

        discovery = Counter(item["discovery"]["status"] for item in results.values())
        verification = Counter(item["verification"]["status"] for item in results.values())
        summary = {"schema_version": 2, "counts": counts, "discovery": dict(discovery),
                   "verification": dict(verification), "cases": results,
                   "unexpected_outcomes": unexpected_outcomes}
        summary_path = self.output / "summary.json"
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(counts, indent=2))
        for name, item in results.items():
            print(f"{name}  discovery={item['discovery']['status']}  verification={item['verification']['status']}")
            if item.get("unexpected"):
                print(f"  Unexpected results {json.dumps(item['unexpected'], sort_keys=True)}")
        print(f"Benchmark summary: {summary_path}")
        return 2 if unexpected_setup else int(bool(unexpected_outcomes))

    def score_case(self, name, relative_proposal):
        destination = self.output / name
        destination.mkdir()
        try:
            case = EvalCase(ROOT / name)
            if case.requires_proposal != (relative_proposal is not None):
                raise ValueError("Benchmark sample does not match the case's proposal requirement.")
            proposal = None
            if relative_proposal is not None:
                source = case.path / relative_proposal
                proposal = json.loads(source.read_text())
                shutil.copyfile(source, destination / "proposal.json")
                metadata = source.with_name("generation.json")
                if metadata.is_file():
                    shutil.copyfile(metadata, destination / metadata.name)
            evaluation = HarborEval(case, destination)
            evaluation.require_harbor()
            score = evaluation.score()
            artifacts = score.artifacts.relative_to(self.output)
            evidence = json.loads((score.artifacts / "outcome.json").read_text())
            result = {
                "outcome": score.status,
                "score": score.reward,
                "proposal": str(Path(name) / "proposal.json") if proposal is not None else None,
                "validation_report": str(artifacts / "validation.json"),
                "harbor_reward": str(artifacts / "reward.txt"),
                "discovery": evidence["discovery"],
                "verification": evidence["verification"],
            }
            if proposal is not None:
                result.update(provider=proposal["provider"], model=proposal["model"])
            scan_report = score.artifacts / "scan.json"
            if scan_report.is_file():
                result["scan_report"] = str(artifacts / scan_report.name)
            if (score.artifacts / "review.json").is_file():
                result["review_report"] = str(artifacts / "review.json")
            if score.reason:
                result["reason"] = score.reason
            return result
        except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
            report = destination / "validation.json"
            report.write_text(json.dumps({
                "status": "not_run", "outcome": "setup_error", "reason": str(error),
            }, indent=2) + "\n")
            return {
                "outcome": "setup_error", "score": None, "reason": str(error),
                "validation_report": str(report.relative_to(self.output)),
                "discovery": {"status": "unavailable"},
                "verification": {"status": "unavailable"},
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path, help="New directory for the benchmark results")
    args = parser.parse_args()
    try:
        return Benchmark(args.output_dir.resolve()).run()
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f"Benchmark failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
