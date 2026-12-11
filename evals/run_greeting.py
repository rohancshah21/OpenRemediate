"""Score a saved or freshly generated proposal with the pinned Harbor greeting task."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.request import urlopen


TASK = Path(__file__).resolve().with_name("greeting")
PINS = dict(line.split("=", 1) for line in (TASK / "environment/pins.env").read_text().splitlines())
REPO = TASK.parents[1]
SOURCE_PATH = "tests/fixtures/greeting.js"


def ollama_info(endpoint):
    with urlopen(f"http://127.0.0.1:11434/api/{endpoint}", timeout=5) as response:
        return json.load(response)


def generate(output):
    model = PINS["MODEL"]
    installed = next((entry for entry in ollama_info("tags")["models"] if entry["name"] == model), None)
    if installed is None:
        raise ValueError(f"Pull {model} into Ollama before generating a proposal.")
    ollama_version = ollama_info("version")["version"]

    with TemporaryDirectory(prefix="openremediate-greeting-") as directory:
        workspace = Path(directory).resolve()
        fixture, app = workspace / "fixture", workspace / "app"
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--", str(REPO), str(fixture)], check=True)
        git = ["git", "-C", str(fixture)]
        subprocess.run([*git, "checkout", "-q", "--detach", PINS["FIXTURE_REVISION"]], check=True)
        subprocess.run([*git, "worktree", "add", "-q", "--detach", str(app), PINS["OPENREMEDIATE_REVISION"]], check=True)

        cli = [sys.executable, "-m", "openremediate.cli"]
        env = {**os.environ, "PYTHONPATH": str(app)}
        context = subprocess.check_output([
            *cli, "context", str(fixture), "--file", SOURCE_PATH, "--start-line", "1", "--end-line", "1",
            "--description", "Change the default greeting to Welcome!",
        ], cwd=app, env=env)
        context_path = workspace / "context.json"
        context_path.write_bytes(context)
        started = datetime.now(UTC)
        start = perf_counter()
        proposal = subprocess.check_output([
            *cli, "propose", str(context_path), "--provider", "ollama", "--model", model,
        ], cwd=app, env=env)
        elapsed = perf_counter() - start

    (output / "proposal.json").write_bytes(proposal)
    metadata = {
        "provider": "ollama",
        "model": model,
        "model_digest": installed["digest"],
        "ollama_version": ollama_version,
        "generation_started_at_utc": started.isoformat(),
        "generation_seconds": round(elapsed, 3),
        "openremediate_revision": PINS["OPENREMEDIATE_REVISION"],
        "fixture_revision": PINS["FIXTURE_REVISION"],
    }
    (output / "generation.json").write_text(json.dumps(metadata, indent=2) + "\n")


def score(output, expected):
    mount = {
        "type": "bind", "source": str(output / "proposal.json"),
        "target": "/input/proposal.json", "read_only": True,
    }
    jobs = output / "harbor"
    subprocess.run([
        "harbor", "run", "-p", str(TASK), "-e", "docker", "-a", "nop",
        "--jobs-dir", str(jobs), "--job-name", "greeting",
        "--mounts", json.dumps([mount]),
    ], check=True)
    rewards = list(jobs.glob("greeting/*/verifier/reward.txt"))
    if len(rewards) != 1 or not rewards[0].with_name("validation.json").is_file():
        raise ValueError(f"Harbor did not produce one reward and validation report. See {jobs}.")
    reward = int(rewards[0].read_text().strip())
    print(f"Harbor score: {reward}")
    print(f"Verifier artifacts: {rewards[0].parent}")
    if expected is not None and reward != expected:
        raise ValueError(f"Expected score {expected}; got {reward}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--proposal", type=Path, help="Score an existing proposal")
    mode.add_argument("--generate", action="store_true", help="Generate with local Qwen, then score")
    parser.add_argument("--output-dir", required=True, type=Path, help="New directory for candidate and results")
    parser.add_argument("--expect-score", type=int, choices=(0, 1), help="Fail if Harbor gives a different score")
    args = parser.parse_args()
    try:
        version = subprocess.check_output(["harbor", "--version"], text=True).strip()
        if version != PINS["HARBOR_VERSION"]:
            raise ValueError(f"Expected Harbor {PINS['HARBOR_VERSION']}; found {version}.")
        output = args.output_dir.resolve()
        output.mkdir(mode=0o700)
        if args.generate:
            generate(output)
        else:
            shutil.copyfile(args.proposal, output / "proposal.json")
        score(output, args.expect_score)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"Greeting eval failed: {error}\n")


if __name__ == "__main__":
    main()
