"""Assemble, generate, and score declarative OpenRemediate Harbor cases."""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parent
SHARED = ROOT / "shared"


@dataclass(frozen=True)
class GitPin:
    url: str
    revision: str

    def checkout(self, path):
        subprocess.run(["git", "init", "-q", str(path)], check=True)
        git = ["git", "-C", str(path)]
        subprocess.run([*git, "fetch", "-q", "--depth=1", "--", self.url, self.revision], check=True)
        subprocess.run([*git, "checkout", "-q", "--detach", self.revision], check=True)


@dataclass(frozen=True)
class Score:
    reward: int
    artifacts: Path
    status: str
    reason: str | None


class EvalCase:
    """Case-specific data, checks, and saved controls."""

    def __init__(self, path):
        self.path = path
        self.name = path.name
        self.config = tomllib.loads((path / "case.toml").read_text())
        pins = tomllib.loads((SHARED / "pins.toml").read_text())
        self.harbor_version = pins["harbor"]
        self.model = pins["model"]
        self.app = GitPin(**pins["openremediate"])
        self.fixture = GitPin(**self.config["fixture"])
        self.requires_proposal = self.config.get("score", {}).get("expected") != "clean_input"
        self.discovery = self.config.get("score", {}).get("require_discovery", False)
        self.image = pins["image"]
        self.issue = self.config.get("issue")
        self.controls = {file.stem: file for file in (path / "controls").glob("*.json")}

    def stage(self, destination):
        """Build a self-contained Harbor task from the shared files and case checks."""
        task = destination / self.name
        task.mkdir(parents=True)
        shutil.copyfile(SHARED / "task.toml", task / "task.toml")
        instruction = (
            self.issue["description"] + "\n\nThe verifier scores a saved proposal at `/input/proposal.json`.\n"
            if self.requires_proposal else
            "Scan the pinned checkout and verify it has zero findings and no proposal input.\n"
        )
        (task / "instruction.md").write_text(instruction)
        environment = task / "environment"
        environment.mkdir()
        template = SHARED / "environment"
        shutil.copyfile(template / "docker-compose.yaml", environment / "docker-compose.yaml")
        (environment / "Dockerfile").write_text(
            f"FROM {self.image}\n\n" + (template / "Dockerfile.in").read_text()
        )
        ruleset_sha256 = self.config.get("scan", {}).get("ruleset_sha256")
        if ruleset_sha256 is not None:
            with (environment / "Dockerfile").open("a") as dockerfile:
                dockerfile.write(
                    'ENV OPENREMEDIATE_RULE_CACHE=/opt/source-rule-cache\n'
                    f'ENV OPENREMEDIATE_RULESET_SHA256={ruleset_sha256}\n'
                    'RUN python3 -c "'
                    'from openremediate.analysis.source_profile import PublicSourceProfile; '
                    'PublicSourceProfile().config()"\n'
                )
        pins = {
            "OPENREMEDIATE_URL": self.app.url,
            "OPENREMEDIATE_REVISION": self.app.revision,
            "SOURCE_URL": self.fixture.url,
            "FIXTURE_REVISION": self.fixture.revision,
        }
        (task / "environment/pins.env").write_text(
            "".join(f"{key}={shlex.quote(value)}\n" for key, value in pins.items())
        )
        shutil.copytree(SHARED / "tests", task / "tests")
        probes = self.path / "tests"
        if probes.is_dir():
            shutil.copytree(probes, task / "tests/case")
        shutil.copyfile(self.path / "case.toml", task / "tests/case.toml")
        return task


class HarborEval:
    """Run the same host generation and Docker scoring for every case."""

    def __init__(self, case, output):
        self.case = case
        self.output = output

    def require_harbor(self):
        version = subprocess.check_output(["harbor", "--version"], text=True).strip()
        if version != self.case.harbor_version:
            raise ValueError(f"Expected Harbor {self.case.harbor_version}; found {version}.")

    @staticmethod
    def ollama_info(endpoint):
        with urlopen(f"http://127.0.0.1:11434/api/{endpoint}", timeout=5) as response:
            return json.load(response)

    def generate(self):
        model = self.case.model
        installed = next((item for item in self.ollama_info("tags")["models"] if item["name"] == model), None)
        if installed is None:
            raise ValueError(f"Pull {model} into Ollama before generating a proposal.")
        ollama_version = self.ollama_info("version")["version"]
        issue = self.case.issue
        proposal_format = issue.get("proposal_format", "unified_diff")

        with TemporaryDirectory(prefix="openremediate-harbor-") as directory:
            workspace = Path(directory).resolve()
            app, fixture = workspace / "app", workspace / "fixture"
            app_revision = self.case.app.revision
            if self.case.discovery:
                app = ROOT.parent
                app_revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=app, text=True).strip()
            else:
                self.case.app.checkout(app)
            self.case.fixture.checkout(fixture)
            cli = [sys.executable, "-m", "openremediate.cli"]
            env = {**os.environ, "PYTHONPATH": str(app)}
            if self.case.discovery:
                env["OPENREMEDIATE_RULESET_SHA256"] = self.case.config["scan"]["ruleset_sha256"]
                scanned = subprocess.check_output([*cli, "scan", str(fixture), "--public-profile"], cwd=app, env=env)
                (self.output / "scan.json").write_bytes(scanned)
                report_path = workspace / "scan.json"
                report_path.write_bytes(scanned)
                matches = [
                    item for item in json.loads(scanned)["findings"]
                    if item["path"] == issue["path"] and item["rule_id"] == self.case.config["scan"]["rule"]
                ]
                if len(matches) != 1:
                    raise ValueError("Expected to discover exactly one matching source diagnostic.")
                selection = ["--report", str(report_path), "--fingerprint", matches[0]["fingerprint"]]
            elif "review" in self.case.config:
                review = self.case.config["review"]
                selection = ["--review-report", str(self.case.path / "tests" / review["evidence"]),
                             "--finding-index", str(review["index"])]
            else:
                selection = [
                    "--file", issue["path"], "--start-line", str(issue["start"]), "--end-line", str(issue["end"]),
                    "--description", issue["description"],
                ]
            context = subprocess.check_output([*cli, "context", str(fixture), *selection], cwd=app, env=env)
            context_path = workspace / "context.json"
            context_path.write_bytes(context)
            if proposal_format == "structured_line_edit":
                command = [sys.executable, str(SHARED / "generate_proposal.py"), str(context_path), model]
            elif proposal_format == "unified_diff":
                command = [*cli, "propose", str(context_path), "--provider", "ollama", "--model", model,
                           *(arg for path in issue.get("allow_files", []) for arg in ("--allow-file", path))]
            else:
                raise ValueError(f"Unknown proposal format: {proposal_format}")

            started = datetime.now(UTC)
            start = perf_counter()
            result = subprocess.run(command, cwd=app, env=env, capture_output=True)
            elapsed = perf_counter() - start

        metadata = {
            "provider": "ollama",
            "model": model,
            "model_digest": installed["digest"],
            "ollama_version": ollama_version,
            "generation_started_at_utc": started.isoformat(),
            "generation_seconds": round(elapsed, 3),
            "proposal_format": proposal_format,
            "openremediate_revision": app_revision,
            "fixture_revision": self.case.fixture.revision,
        }
        (self.output / "generation.json").write_text(json.dumps(metadata, indent=2) + "\n")
        if result.returncode:
            (self.output / "generation.stderr").write_bytes(result.stderr)
            raise ValueError(result.stderr.decode(errors="replace").strip() or "Proposal generation failed.")
        (self.output / "proposal.json").write_bytes(result.stdout)

    def score(self):
        task = self.case.stage(self.output / "task")
        mounts = []
        if self.case.requires_proposal:
            mounts.append({
                "type": "bind", "source": str(self.output / "proposal.json"),
                "target": "/input/proposal.json", "read_only": True,
            })
        jobs = self.output / "harbor"
        subprocess.run([
            "harbor", "run", "-p", str(task), "-e", "docker", "-a", "nop",
            "--jobs-dir", str(jobs), "--job-name", task.name, "--mounts", json.dumps(mounts),
        ], check=True)
        rewards = list(jobs.glob(f"{task.name}/*/verifier/reward.txt"))
        if len(rewards) != 1 or not rewards[0].with_name("validation.json").is_file():
            raise ValueError(f"Harbor did not produce one reward and validation report. See {jobs}.")
        reward = int(rewards[0].read_text().strip())
        outcome = json.loads(rewards[0].with_name("outcome.json").read_text())
        print(f"Harbor score: {reward}")
        print(f"Verifier artifacts: {rewards[0].parent}")
        print(f"Verifier outcome: {outcome['status']}")
        return Score(reward, rewards[0].parent, outcome["status"], outcome.get("reason"))


def main(default_case=None, *, score_generated=False):
    parser = argparse.ArgumentParser(description=__doc__)
    cases = {path.parent.name: path.parent for path in ROOT.glob("*/case.toml")}
    if default_case is None:
        parser.add_argument("case", choices=sorted(cases))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--proposal", type=Path, help="Score a saved proposal")
    mode.add_argument("--control", help="Score a named control from the case")
    mode.add_argument("--generate", action="store_true", help="Generate a proposal with local Qwen")
    mode.add_argument("--scan", action="store_true", help="Score a clean-input scan without a proposal")
    parser.add_argument("--output-dir", required=True, type=Path, help="New directory for artifacts")
    parser.add_argument("--expect-score", type=int, choices=(0, 1))
    args = parser.parse_args()
    should_score = not args.generate or score_generated
    if args.expect_score is not None and not should_score:
        parser.error("--expect-score requires a scoring run")
    try:
        case = EvalCase(cases[default_case or args.case])
        if args.scan and case.requires_proposal:
            raise ValueError("--scan requires a clean-input case.")
        if not args.scan and not case.requires_proposal:
            raise ValueError("This clean-input case requires --scan.")
        candidate = args.proposal
        if args.control is not None:
            candidate = case.controls.get(args.control)
            if candidate is None:
                raise ValueError(f"Unknown control {args.control!r}. Available: {', '.join(sorted(case.controls))}")
        output = args.output_dir.resolve()
        evaluation = HarborEval(case, output)
        if should_score:
            evaluation.require_harbor()
        output.mkdir(mode=0o700)
        if args.generate:
            evaluation.generate()
            print(f"Saved proposal and model metadata in {output}", flush=True)
        elif case.requires_proposal:
            shutil.copyfile(candidate, output / "proposal.json")
        if should_score:
            score = evaluation.score()
            if score.status == "setup_error":
                raise ValueError(score.reason)
            if args.expect_score is not None and score.reward != args.expect_score:
                raise ValueError(f"Expected score {args.expect_score}; got {score.reward}.")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"Eval failed: {error}\n")
