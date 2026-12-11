"""Score the saved benchmark proposals and collect one summary."""

import argparse
import json
import shutil
import subprocess
import tomllib
from pathlib import Path

from harbor_eval import ROOT, EvalCase, HarborEval


class Benchmark:
    categories = {
        "passed": "passed_repairs",
        "expected_abstention": "expected_abstentions",
        "setup_error": "setup_errors",
    }

    def __init__(self, output):
        self.output = output
        self.samples = tomllib.loads((ROOT / "benchmark.toml").read_text())["samples"]

    def run(self):
        self.output.mkdir(mode=0o700)
        counts = dict.fromkeys(("passed_repairs", "regressions", "expected_abstentions", "setup_errors"), 0)
        results = {}
        for sample in self.samples:
            name = sample["case"]
            result = self.score_case(name, sample["proposal"])
            category = self.categories.get(result["outcome"], "regressions")
            result["category"] = category
            counts[category] += 1
            results[name] = result

        summary = {"schema_version": 1, "counts": counts, "cases": results}
        summary_path = self.output / "summary.json"
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(counts, indent=2))
        print(f"Benchmark summary: {summary_path}")
        return 2 if counts["setup_errors"] else 0

    def score_case(self, name, relative_proposal):
        destination = self.output / name
        destination.mkdir()
        try:
            case = EvalCase(ROOT / name)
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
            result = {
                "outcome": score.status,
                "score": score.reward,
                "provider": proposal["provider"],
                "model": proposal["model"],
                "proposal": str(Path(name) / "proposal.json"),
                "validation_report": str(artifacts / "validation.json"),
                "harbor_reward": str(artifacts / "reward.txt"),
            }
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
