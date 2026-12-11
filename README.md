# OpenRemediate

OpenRemediate is a local CLI for turning scanner findings and contributor reports into reviewable patches. It captures source context at a Git commit, proposes a diff with a local model, and records what happens when the patch and checks run in disposable checkouts.

## Use cases

- **Review a scanner finding.** The bundled Semgrep rule flags formatted SQLite queries in Python. Validate a proposed fix by checking whether the original finding persists after the patch.
- **Investigate a contributor report.** Provide a committed file, line range, and description to propose a change in any language, including files outside the bundled rule's coverage.
- **Share validation evidence.** Export a bundle so another maintainer can verify the saved diff and rerun validation from their own checkout at the same commit.

## Quickstart

Requires Python 3.11+ and Git. From the repository root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . semgrep==1.187.0
openremediate scan examples
```

The example scan reports one finding in `formatted_query.py`. The JSON includes the Git revision, working-tree state, Semgrep version, ruleset digest, and a fingerprint for each finding.

## Commands

| Command | What it does |
| --- | --- |
| `scan <directory>` | Run the bundled Semgrep rule and emit a JSON report. |
| `context <directory>` | Read committed source for a scan report and finding fingerprint, or for a contributor-supplied file, line range, and description. |
| `propose <context.json>` | Ask a local Ollama model for a single-file diff and rationale, or a reason the finding needs manual review. |
| `validate <checkout> <proposal.json>` | Apply the saved diff at its base commit in a disposable checkout. Report patch application, optional before-and-after behavior checks, and scanner results when the proposal includes scan provenance. |
| `scan-url <https-git-url>` | Scan a pinned public checkout and emit findings for review. |
| `from-url <https-git-url>` | Save a proposal and validation bundle for a selected scanner finding or contributor report. |
| `replay <checkout> <bundle.json>` | Verify the bundle's base commit and diff digest, then rerun validation. Review the recorded behavior command before opting in with `--run-check`. |

## Propose and validate a patch

Start [Ollama](https://ollama.com/download) and pull the example model. Ollama is required for `propose` only.

```sh
ollama pull qwen2.5-coder:7b
artifacts=$(mktemp -d)

openremediate context . --file examples/formatted_query.py \
  --start-line 3 --end-line 3 --description "Use bound parameters for the name." \
  > "$artifacts/context.json"

openremediate propose "$artifacts/context.json" --provider ollama \
  --model qwen2.5-coder:7b > "$artifacts/proposal.json"

openremediate validate . "$artifacts/proposal.json" --bundle "$artifacts/bundle.json"
```

Review the saved proposal before applying it to your working checkout. To add a behavior check, append `--check <command> [args...]` to validation. Use a command you trust because it runs with your local user permissions.

Run the end-to-end checks with `python3 tests/verify_scanner.py`.

## Start from a public Git URL

With Ollama running, try a contributor report against the public Spoon-Knife fixture. Use a new output directory. Omit `--ref` to use the remote's default branch.

```sh
openremediate from-url https://github.com/octocat/Spoon-Knife.git \
  --ref 58060701b538587e8b4ab127253e6ed6fbdc53d1 \
  --file test.md --start-line 1 --end-line 1 \
  --description 'Replace the placeholder "asd" with "Welcome!".' \
  --provider ollama --model qwen2.5-coder:7b --output-dir spoon-knife-review
```

The fetched commit is pinned in `proposal.json` and `validation-bundle.json`. This command checks patch application. If the model asks for manual review, the reason is printed and saved in `proposal.json`. To verify a bundle on another checkout containing the pinned commit, run `openremediate replay <checkout> spoon-knife-review/validation-bundle.json` with Ollama stopped.

### Select a scanner finding

Scan the public Python fixture, then copy the fingerprint of the finding you want to review. An empty result has `"findings": []`.

```sh
url=https://github.com/rohancshah21/OpenRemediate.git
artifacts=$(mktemp -d)
openremediate scan-url "$url" --ref b49844f28202befd8e93094f440e96018d627cd8 > "$artifacts/scan.json"
python -m json.tool "$artifacts/scan.json"
```

The fixture reports one finding. Use its fingerprint below, or substitute a fingerprint you reviewed in another report. Run with Ollama available:

```sh
openremediate from-url "$url" --report "$artifacts/scan.json" \
  --fingerprint 267026dd0c16746a26d38e3e561fa67cb52d928db50a34c4d5438271dc2ce2ff \
  --provider ollama --model qwen2.5-coder:7b --output-dir "$artifacts/review"
```

`from-url` fetches the commit recorded in the scan report. The bundle records whether the finding appears before and after the patch. Replay needs the same Semgrep version and ruleset, and works with Ollama stopped.

## Harbor greeting eval

This task scores a saved proposal for the JavaScript greeting fixture. It uses pinned Harbor, OpenRemediate, fixture, and Docker image versions. Install Harbor with Python 3.12+ and start Docker with Compose.

```sh
python3 -m pip install 'harbor==0.28.0'
results=$(mktemp -d)
python3 evals/run_greeting.py --proposal evals/greeting/controls/correct.json --output-dir "$results/correct" --expect-score 1
python3 evals/run_greeting.py --proposal evals/greeting/controls/wrong-greeting.json --output-dir "$results/wrong" --expect-score 0
```

With Ollama stopped, expect scores of **1** and **0**, respectively. Both diffs apply. The verifier runs the same Node.js check before and after the patch and scores whether the exported greeting changes from `hello` to `Welcome!`. Each trial saves `validation.json` next to `reward.txt`.

To score a fresh proposal, start Ollama with `qwen2.5-coder:7b` available:

```sh
python3 evals/run_greeting.py --generate --output-dir "$results/qwen"
```

Generation runs on the host and saves `proposal.json` and `generation.json`, which records the model digest, Ollama version, UTC start time, and elapsed seconds. Harbor scores the saved proposal with Docker networking disabled. You can rescore that file later with `--proposal` and a new output directory.
