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

## Scan report

Here is an example from a Git checkout with local changes.

```json
{
  "schema_version": 2,
  "provenance": {
    "commit_sha": "eee391ffcf1e33daa6ce94f0559a24d0c4794620",
    "working_tree": "dirty",
    "scanner_version": "1.187.0",
    "ruleset_sha256": "e3cf68f2e3fc717a72a1098723e9fa4a3cf34ecdeb27156973c78dd152132926"
  },
  "findings": [
    {
      "fingerprint": "d2858058eeeb93b8106e41ca170cd9f4a4b2befdeb742b56296c6ee6bf156cae",
      "rule_id": "sqlite-formatted-query",
      "path": "formatted_query.py",
      "start": {
        "line": 3,
        "col": 12,
        "offset": 77
      },
      "end": {
        "line": 3,
        "col": 73,
        "offset": 138
      },
      "severity": "WARNING",
      "message": "Pass values separately from SQL text using SQLite placeholders."
    }
  ]
}
```

- `schema_version` identifies the JSON report format.
- `commit_sha` is the full Git commit at HEAD when the scan starts. It is `null` in a repository with no commits and in a directory outside a Git worktree.
- `working_tree` describes the entire Git checkout, even when scanning a subdirectory. It is `dirty` when Git reports staged, unstaged, or non-ignored untracked changes, `clean` when Git reports none, and `not_git` outside a Git worktree. A repository with no commits can be clean or dirty.
- `scanner_version` is the Semgrep version that produced the results. `ruleset_sha256` is the SHA-256 digest of the bundled rule file used for the scan.
- Each finding's `fingerprint` hashes its rule ID, scan-relative path, and start and end coordinates. Moving a finding or changing its source range can change the fingerprint.

The CLI scans the files on disk. In a dirty checkout, the commit SHA gives the base revision, while the results can reflect local edits. Git and Semgrep must be available on your PATH.

A completed scan exits with status `0` and prints a JSON report. A scan with no findings has an empty `findings` list. A failed scan exits with status `2` and prints a diagnostic to stderr.

## Verify the scanner

From the root of a fresh checkout on macOS or Linux, with Python 3.11+ and Git available:

```sh
python3 tests/verify_scanner.py
```

The check installs OpenRemediate and Semgrep 1.187.0 into a temporary virtual environment. It verifies the expected finding, the empty report for the parameterized example, repeatable provenance and fingerprints, and the exit code and diagnostic for a simulated scanner failure. It also checks context intake from a scan finding and a manually reported JavaScript issue.

## Read source context for a finding

Use `context` to turn a scan result or a contributor report into the same JSON record. For a scan result, pass the same checkout directory or subdirectory originally passed to `scan`. Set `FINGERPRINT` to the finding’s fingerprint from the report.

```sh
openremediate scan examples > /tmp/openremediate-scan.json
openremediate context examples --report /tmp/openremediate-scan.json --fingerprint "$FINGERPRINT"
```

For a contributor report, pass a repository-relative path and an inclusive, 1-based line range. This works with any committed text file, including languages outside the bundled ruleset.

```sh
openremediate context . --file examples/formatted_query.py \
  --start-line 3 --end-line 3 --description "Use bound parameters for the name."
```

Scan findings resolve against the report's recorded commit. Manual findings resolve against the checkout's HEAD. Scan a clean checkout when gathering context for a report so its source locations match the committed file. Uncommitted edits are absent from excerpts.

The record includes a schema version, commit SHA, normalized finding, and numbered source lines. Excerpts include up to three lines of surrounding context, at most 40 lines total and 300 characters per line, with truncation flags. Unavailable revisions, missing files, and paths outside the checkout produce diagnostics on stderr and exit status `2`.

## Intended workflow

1. **Scan a specific revision.** Run a pinned ruleset and produce a reproducible report with source locations and scanner metadata.
2. **Review findings in context.** Use nearby code and repository conventions to explain why a finding matters and identify cases that need manual review.
3. **Propose a focused patch.** Prefer predictable transformations for well-understood patterns and use AI assistance where repository context helps. Give the maintainer a unified diff and a rationale.
4. **Collect validation evidence.** Apply the patch in a disposable workspace, run relevant checks, and rescan. Report patch application, test results, and scanner results separately, including checks that were skipped or could not run.
5. **Hand the change to the maintainer.** Make the diff and evidence available for local review. An optional GitHub integration would let a maintainer approve opening a pull request with that material attached.

## Project direction

The local CLI gives maintainers a way to try the workflow on a small, clearly defined set of Python patterns. As it matures, OpenRemediate aims to provide reproducible reports, isolated validation, and benchmarks that measure finding quality, patch acceptance, and validation outcomes. Those results will guide which languages and rules to support and whether a shared service or web interface would help teams review findings together.
