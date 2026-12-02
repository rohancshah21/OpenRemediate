# OpenRemediate

OpenRemediate aims to help maintainers turn static-analysis findings into reviewable security fixes. The project starts with a local CLI and is designed to grow into a remediation workflow that explains each finding, proposes a focused patch, and records the evidence a maintainer needs to review it.

## Try the CLI

The proof of concept scans a local directory with Semgrep. It ships with one Python rule that flags formatted strings passed directly to a database cursor’s `execute` method and suggests using bound parameters.

From the repository root, with Python 3.11 or newer:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . semgrep
openremediate scan examples
```

The example reports one candidate in `formatted_query.py`. The parameterized query in `bound_query.py` produces no finding. To try the rule on your own code, pass the path to a local directory you’re authorized to scan.

The CLI writes JSON containing the scanner version, rule ID, source location, severity, and remediation guidance. A completed scan exits with status `0`, including when it finds candidates. A failed scan exits with status `2`.

## Intended workflow

1. **Scan a specific revision.** Run a pinned ruleset and produce a reproducible report with source locations and scanner metadata.
2. **Review findings in context.** Use nearby code and repository conventions to explain why a finding matters and identify cases that need manual review.
3. **Propose a focused patch.** Prefer predictable transformations for well-understood patterns and use AI assistance where repository context helps. Give the maintainer a unified diff and a rationale.
4. **Collect validation evidence.** Apply the patch in a disposable workspace, run relevant checks, and rescan. Report patch application, test results, and scanner results separately, including checks that were skipped or could not run.
5. **Hand the change to the maintainer.** Make the diff and evidence available for local review. An optional GitHub integration would let a maintainer approve opening a pull request with that material attached.

## Project direction

The local CLI gives maintainers a way to try the workflow on a small, clearly defined set of Python patterns. As it matures, OpenRemediate aims to provide reproducible reports, isolated validation, and benchmarks that measure finding quality, patch acceptance, and validation outcomes. Those results will guide which languages and rules to support and whether a shared service or web interface would help teams review findings together.
