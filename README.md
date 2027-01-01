# OpenRemediate

**Review Python repositories, propose patches with local AI, and verify fixes before opening a pull request.**

Start with a Git URL, a local checkout, or a reported issue. OpenRemediate uses Semgrep for static analysis and Ollama for local code review and patch generation. No paid model API key is required.

## Quickstart

Install Python 3.11+, Git, curl, and [Ollama](https://ollama.com/). Start Ollama, then run the following in a terminal.

```sh
git clone https://github.com/rohancshah21/OpenRemediate.git
cd OpenRemediate
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . semgrep==1.187.0
ollama pull qwen2.5-coder:7b
```

Review a public Python repository you maintain. Replace `OWNER/REPO` with its GitHub path.

```sh
openremediate review https://github.com/OWNER/REPO.git > review.json
```

Open `review.json` and inspect `review.findings` for candidates and source citations. Check `review.coverage` to see how much code the model saw. A review can cover only part of a repository.

## Commands

| Goal | Commands |
| --- | --- |
| Scan local or remote Python code | `scan`, `scan-url` |
| Review behavior or rank findings | `review`, `triage` |
| Gather source and propose a patch | `context`, `propose` |
| Generate and validate a repair from a URL | `from-url` |
| Check a patch or reproduce a result | `validate`, `replay` |
| Approve a draft GitHub pull request | `publish` |

[CLI examples](docs/cli.md) · [Verification and replay](docs/verification.md)

## Repository structure

```text
OpenRemediate/
├── openremediate/
│   ├── cli.py        # Command entry point
│   ├── analysis/     # Static scanning and rescans
│   ├── findings/     # Source context, model review, and evidence
│   ├── repair/       # Patch generation, validation, and replay
│   └── workflows/   # Public URL intake and GitHub publishing
├── docs/            # Usage, architecture, and evaluation guides
├── evals/           # Benchmark cases, runners, and saved evidence
├── examples/        # Sample Python inputs
└── tests/           # CLI and engine tests
```

[Architecture diagram](docs/architecture.md)

## Evaluations

Finding a bug and fixing it are separate outcomes. The [evaluation suite](docs/evaluations.md) scores discovery and repair independently, including cases where the right response is to leave the code unchanged.
