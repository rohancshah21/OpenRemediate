# OpenRemediate

OpenRemediate is a local CLI for reviewing and fixing security findings in Python source and stubs. It scans source without running the target code, imports external findings through SARIF, and uses local Ollama to explain or propose a repair for a selected finding.

## Quickstart

With Python 3.11+, Git, and curl installed, run:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . semgrep==1.187.0
openremediate scan examples
openremediate scan-url https://github.com/OWNER/REPO.git --ref COMMIT > scan.json
```

Scan reports identify the commit, scanner version, ruleset digest, files checked, and finding fingerprints. Automatic discovery uses the security findings from Semgrep's maintained Python ruleset. SARIF can supply Python findings from other analyzers.

## Architecture

<img width="2160" height="1230" alt="architecture_v1" src="https://github.com/user-attachments/assets/096d9c82-c9fd-42c9-9199-05d46c18b232" />

## Commands

| Command | What it does |
| --- | --- |
| `scan <directory>` | Scan local Python source and report findings as JSON. |
| `scan-url <url>` | Scan Python source from a pinned public HTTPS Git checkout. Add `--model` to include local Ollama review. |
| `context <directory>` | Extract committed Python source around a finding or reported issue. |
| `triage <report.json>` | Rank selected findings with local Ollama and committed Python context. |
| `review <url>` | Review Python API behavior in the project's production packages with local Qwen. |
| `review <checkout> --model <tag>` | Review committed Python modules with local Ollama and cite candidate findings. |
| `propose <context.json>` | Ask Ollama for a single-file repair or a manual-review reason. |
| `from-url <url>` | Generate and validate a proposal for a selected finding or Python issue. |
| `validate <checkout> <proposal.json>` | Apply the saved patch in a disposable checkout and record validation evidence. |
| `replay <checkout> <bundle.json>` | Verify the base and diff digest and reproduce validation. |
| `publish <bundle.json>` | Preview a saved patch and open an approved draft GitHub PR. |

- **Select a finding.** Pass `--report scan.json --fingerprint SHA256` to `context` or `from-url`. To import a Python diagnostic, use `context --sarif report.sarif --revision COMMIT --result-id 0:0` with the checkout path. For a contributor report, pass `from-url` a repository URL and either `--issue https://github.com/OWNER/REPO/issues/NUMBER` or a plain-language `--description`. OpenRemediate searches committed Python source, asks local Ollama to select a relevant excerpt, and records the selected file and lines. Public issues can be read anonymously. Set `GH_TOKEN` if you hit GitHub’s anonymous rate limit. Add `--file`, `--start-line`, and `--end-line` with a description to select a location yourself.
- **Inspect related source.** Context includes bounded, line-numbered excerpts from the enclosing definition, statically linked callers or imported helpers, and relevant tests where found. All excerpts come from the pinned commit. Extra files require explicit approval before Ollama can propose edits to them.
- **Discover issues from a URL.** Run `scan-url <url> --model qwen2.5-coder:7b` on a repository you are authorized to assess. The report preserves the Semgrep findings and adds `review.findings` with source citations, assumptions, and confidence. The review lists the original line ranges it inspected and any it skipped. Large modules are reviewed in overlapping chunks within the review budget. To propose a fix for a model-only finding, pass the saved report to `from-url <url> --review-report report.json --finding-index 0` along with your provider, model, and output options. Select scanner-backed findings by fingerprint to retain the analyzer rerun. Model-only verification uses a maintainer-approved behavior check.
- **Check Python API behavior.** Run `openremediate review https://github.com/OWNER/REPO.git > review.json`. The URL workflow uses local `qwen2.5-coder:7b` by default. Use `--model` to select another installed model or `--revision` to pin a full commit SHA. Inspect `review.coverage`, `review.skipped_modules`, and `review.findings`. A file counts as seen when the review includes an excerpt. Pass `--review-report review.json --finding-index 0` to `from-url` to propose a repair for the first candidate.
- **Review authorized source.** Run `openremediate review . --model qwen2.5-coder:7b` from a checkout you’re authorized to assess. Review reads the committed snapshot at HEAD or `--revision` and reports reviewed and skipped modules. It requires a locally installed Ollama model, sends batches of up to four modules, and reviews up to 12 modules by default. Pass `--report scan.json` to merge overlapping findings from a clean root scan of the same commit. Model findings are candidates with cited evidence, assumptions, and confidence.
- **Focus local review.** Pass `--focused-context` to `review` or `scan-url --model` to review prioritized functions and module-level statements using source-based flagging criteria. Focused review sends compact numbered source and asks for short citations. Claims that cite only supporting code appear under `review_questions`. With at least three requests, focused review reserves part of its budget for uncovered source. The report lists ranges it did not review.
- **Triage or propose a patch.** With Ollama running and `qwen2.5-coder:7b` installed, use `triage scan.json --model qwen2.5-coder:7b` to rank findings. Pass `--provider ollama --model qwen2.5-coder:7b` to `propose` or `from-url` to generate a repair. Repeat `--allow-file` to approve up to two additional Python files with excerpts in the context. Select an Ollama-only candidate using `context . --review-report review.json --finding-index 0`.
- **Verify an Ollama-only repair.** Supply a maintainer-approved regression check that exercises the expected safe behavior. It must fail on the base and pass with the complete patch applied. Keep the check independent of the proposed edits.
- **Validate and replay a repair.** `verified` means the same Semgrep version and ruleset confirmed the original finding cleared, found no new findings in scope, and any supplied behavior check passed on the patched checkout. Add `--check <command> [args...]` as the final option to `validate` or `from-url` and use `--run-check` to authorize the recorded command on replay. Replay works with Ollama stopped. External SARIF findings retain their analyzer identity and report analyzer verification as unavailable. Use a fresh scan to verify a finding from a retired ruleset.
- **Reproduce a ruleset.** OpenRemediate caches the exact downloaded ruleset by digest in `~/.cache/openremediate/rules`. Use `OPENREMEDIATE_RULE_CACHE` to point to a different cache. Replay uses the saved digest and reports when the exact ruleset cannot be retrieved.
- **Publish a draft PR.** Sign in with GitHub CLI and run `openremediate publish bundle.json`. Review the target, exact diff, and validation evidence, then type `publish` to approve. A retry returns the same open PR URL. Use `--same-repo` to push a review branch to a repository where you have write access.

## Evals

The Harbor benchmark covers weak hashing, TLS certificate verification, cross-file tenant authorization, abstention, clean input, and a missing validation executable. It also tracks a held-out Click regression. With Docker Compose running, install `harbor==0.28.0` and use `python evals/run_benchmark.py --output-dir <new-directory>`. The run records discovery and verification separately in `summary.json` and saves scanner output, saved model evidence, and validation reports. The Docker verifier scores saved proposals with Ollama offline. The benchmark exits nonzero when a case deviates from its pinned expected discovery, verification, or outcome. Run `python3 tests/verify_scanner.py` for the scanner and bundle smoke test.

Run the source-only discovery benchmark with `python evals/discovery.py run RESULTS --model qwen2.5-coder:7b --repairs HARBOR_RESULTS/summary.json`. The optional repair summary comes from the saved-proposal Harbor benchmark. Rebuild the discovery scores offline with `python evals/discovery.py score RESULTS`. Each review sees only pinned source. Fixture cases use their listed Python files and AiiDAlab uses the repository review budget. A discovery match requires a relevant claim and a citation covering the expected line. Other candidates need independent assessment.

Pass `--structured-context` to `review`, `scan-url --model`, or the discovery benchmark to keep functions together where they fit and include module imports. Pass `--check-evidence` to the CLI review to annotate model claims with a verdict and reason. To compare the checker on identical candidates, use `python evals/discovery.py check RESULTS --output CHECKED_RESULTS` with the discovery model installed. Each check sees the claim and bounded source from the pinned commit.
