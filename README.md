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
| `publish <bundle.json>` | Preview a patch and publish an approved draft GitHub PR through your fork. |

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

## Publish a draft pull request

Install [GitHub CLI](https://cli.github.com/) and sign in with `gh auth login`. Then publish a bundle created from a GitHub.com URL:

```sh
openremediate publish spoon-knife-review/validation-bundle.json
```

For a bundle made from a local checkout without a recorded URL, pass `--repo OWNER/REPO`. The upstream default branch is used unless you specify `--base BRANCH`. The recorded commit must be on that branch's history.

The command shows the upstream target, fork, exact staged diff, and saved validation report. Type `publish` to approve creating the fork if needed, pushing a branch there, and opening a draft PR with the validation outcomes and diff digest. Running the same command again returns the existing PR URL. The command keeps your local checkout untouched.

## Harbor evals

One runner scores saved proposals for the JavaScript greeting fixture and the held-out [Click help regression](https://github.com/pallets/click/issues/3298). It uses pinned Harbor, OpenRemediate, fixture, and Docker image versions. Install Harbor with Python 3.12+ and start Docker with Compose.

```sh
python3 -m pip install 'harbor==0.28.0'
results=$(mktemp -d)
python3 evals/run.py greeting --control correct --output-dir "$results/greeting-correct" --expect-score 1
python3 evals/run.py greeting --control wrong-greeting --output-dir "$results/greeting-wrong" --expect-score 0
python3 evals/run.py click-help-default --control upstream --output-dir "$results/click-upstream" --expect-score 1
```

Scoring works with Ollama stopped. The verifier runs OpenRemediate's `validate` command against both disposable checkouts and saves `validation.json`, `outcome.json`, and `reward.txt`. The Click control uses the source-only [upstream fix](https://github.com/pallets/click/pull/3299) and imports Click directly from each checkout under validation.

### Generate and score a fresh proposal

Start Ollama for generation. You can stop it before scoring.

```sh
ollama pull qwen2.5-coder:7b
python3 evals/run.py click-help-default --generate --output-dir "$results/click-qwen"
python3 evals/run.py click-help-default --proposal "$results/click-qwen/proposal.json" --output-dir "$results/click-qwen-score"
```

Generation runs on the host and saves the proposal, model digest, Ollama version, and timing. The read-only proposal is scored in a network-disabled Docker container. The existing `run_greeting.py` and `run_click.py` commands also work.

### Add a case

Add a directory under [`evals/`](evals) with a `case.toml` defining the fixture commit, issue, check command, and expected outcomes. The check command can use a shared probe under `/tests/` or a case-specific probe staged from `tests/` to `/tests/case/`. Save any control proposals under `controls/`. The probe runs from the checkout under validation, prints a JSON object with a named `cases` map, and exits `0` when all cases pass or `1` when any case fails. The [Click case](evals/click-help-default/case.toml) shows how to require specific baseline failures and patched outcomes. The runner assembles the Harbor task under the output directory using the shared environment and verifier.

### Replay the saved benchmark

With Docker running, run all five cases in one command. Ollama can be stopped. Docker may need network access for the initial image builds.

```sh
results=$(mktemp -d)
python3 evals/run_benchmark.py --output-dir "$results/benchmark"
```

The suite replays the saved Qwen greeting repair, the held-out Qwen Click regression, and a manual-review control. It also scans a pinned clean Python directory without generating a proposal and validates the saved greeting patch with an intentionally missing executable. The ambiguous case awards a point for requesting the missing information. The saved Qwen proposal that guesses the wording can be scored separately.

```sh
python3 evals/run.py greeting-abstention --control qwen-guessed \
  --output-dir "$results/guessed" --expect-score 0
```

The benchmark writes `summary.json` with counts for passed repairs, regressions, clean inputs, expected abstentions, and setup errors. Each run keeps a copy of its proposals and verifier reports. The checked-in reference validation reports live under each case's `benchmark/` directory. The regression count includes incorrect patches and unexpected abstention or patch decisions. The missing executable is counted as a setup error, with its diagnostic in the summary and validation report. The benchmark exits `2` for unexpected setup errors or if the missing-toolchain case fails to produce its expected diagnostic.
