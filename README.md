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
