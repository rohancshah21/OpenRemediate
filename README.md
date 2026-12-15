# OpenRemediate

OpenRemediate is a local CLI that turns scanner findings and contributor reports into reviewable patches. It gives a local AI model committed source context, validates proposed changes in disposable checkouts, and saves evidence that another maintainer can replay or review in a draft GitHub pull request.

## Quickstart

Requires Python 3.11+ and Git. From the repository root, run:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . semgrep==1.187.0
openremediate scan examples
```

The bundled Semgrep rule flags one formatted SQLite query in `examples/formatted_query.py`. The JSON report includes the commit, working-tree state, scanner version, ruleset digest, and a fingerprint for each finding.

## Commands

| Command | What it does |
| --- | --- |
| `scan <directory>` | Scan a local checkout and report findings as JSON. |
| `scan-url <url>` | Scan a public HTTPS Git repository at a pinned revision. |
| `context <directory>` | Extract committed source around a selected finding or contributor-reported issue. |
| `propose <context.json>` | Ask a local Ollama model for a single-file diff or a manual-review reason. |
| `from-url <url>` | Turn a selected scan finding or contributor report into a saved proposal and validation bundle. |
| `validate <checkout> <proposal.json>` | Apply the patch in a disposable checkout and record application, behavior checks, and scanner outcomes separately. |
| `replay <checkout> <bundle.json>` | Verify the base commit and diff digest, then rerun validation. |
| `publish <bundle.json>` | Preview a patch and open an approved draft GitHub PR from your fork. |

- **Select an issue.** Pass `--report scan.json --fingerprint SHA256` to `context` for a scanner finding. For a contributor report, pass `--file`, `--start-line`, `--end-line`, and `--description`.
- **Import a SARIF finding.** Run Ruff with `ruff check --output-format sarif . > report.sarif` on a pinned checkout, then use `openremediate context . --sarif report.sarif --revision <commit-sha> --result-id 0:0`. IDs are zero-based `run:result` indexes or a result GUID. The selected result must identify one file inside the checkout. Save the context and use the same proposal, validation, and replay commands.
- **Verify an imported Ruff unused import.** Install Ruff with `python -m pip install ruff==0.17.7` and run `openremediate validate . proposal.json --bundle bundle.json --verify-ruff`. The pinned profile checks F401 in the selected Python file on both checkouts, targets Python 3.11, and ignores checkout configuration and inline suppressions. The bundle records the recipe for automatic replay with the same Ruff version on `PATH`. A missing or mismatched Ruff reports a failed rescan and an `unverified` verdict. Other imported findings and bundles saved without a Ruff recipe report analyzer verification as `unavailable`.
- **Propose and validate a local patch.** Start [Ollama](https://ollama.com/download), then try the bundled SQLite example:

  ```sh
  ollama pull qwen2.5-coder:7b
  artifacts=$(mktemp -d)
  openremediate context . --file examples/formatted_query.py \
    --start-line 3 --end-line 3 --description "Use bound parameters for the name." > "$artifacts/context.json"
  openremediate propose "$artifacts/context.json" --provider ollama \
    --model qwen2.5-coder:7b > "$artifacts/proposal.json"
  openremediate validate . "$artifacts/proposal.json" --bundle "$artifacts/bundle.json"
  ```

- **Start from a public URL.** Use `scan-url <url> --ref <revision>` to save and review a report. Then run `from-url` with the same URL, `--report`, and `--fingerprint`. For a contributor report, use the file, line range, and description flags instead. Supply `--provider ollama --model qwen2.5-coder:7b --output-dir <new-directory>` to generate artifacts.
- **Check and replay a saved patch.** Add `--check <command> [args...]` to `validate` for a trusted behavior check. `replay` works with Ollama stopped and runs the recorded check only with `--run-check`. Scanner replay uses the recorded Semgrep version and ruleset.
- **Read the verification verdict.** `verified` means the pinned analyzer found the original issue on the base, confirmed it cleared after the patch, and found no new findings in scope. Any supplied behavior check must also pass on the patched checkout. Suppressions and incomplete evidence yield `unverified` with reasons. The verdict is separate from the exit code. Replay shows both fresh and recorded verdicts, with `unavailable` for the recorded verdict in older bundles. Draft PRs show the saved verdict.
- **Publish a draft PR.** Sign in with [GitHub CLI](https://cli.github.com/) using `gh auth login`. Run `openremediate publish "$artifacts/bundle.json"`, adding `--repo OWNER/REPO` when the bundle has no GitHub URL or `--base BRANCH` when targeting a branch other than the default. Review the target, exact diff, and evidence, then type `publish` to approve. A rerun returns the same open PR URL.

## Evals

AI-generated patches need evidence that the reported problem is gone and that behavior still works. OpenRemediate records patch application, before-and-after behavior checks, and scanner results separately. The pinned Harbor benchmark exercises five outcomes, including a successful greeting repair, a held-out Click regression, appropriate manual review, a clean scan, and a missing-tool diagnostic. Each result is evidence for the conditions that case actually checked.

With Python 3.12+ and Docker Compose running, score the saved proposals with Ollama stopped:

```sh
results=$(mktemp -d)
python3 -m venv "$results/harbor"
source "$results/harbor/bin/activate"
python -m pip install 'harbor==0.28.0'
python evals/run_benchmark.py --output-dir "$results/benchmark"
```

The run saves `summary.json` and per-case reports. Use `python3 evals/run.py --help` to score a control or generate a fresh proposal. Each [case manifest](evals/click-help-default/case.toml) declares its fixture, check command, and expected outcomes. Run `python3 tests/verify_scanner.py` to verify scanner finding removal, line shifts, and bundle replay.
