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

The check installs OpenRemediate and Semgrep 1.187.0 into a temporary virtual environment. It verifies the expected finding, the empty report for the parameterized example, repeatable provenance and fingerprints, and the exit code and diagnostic for a simulated scanner failure. It also checks context intake from a scan finding and a manually reported JavaScript issue, then verifies scanner replay for a fixed finding, a shifted finding, and a scanner failure. It verifies bundle replay from a second checkout, including check approval and rejection of a changed diff or missing commit.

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

## Propose a patch for review

`propose` sends the finding description, file path, line range, and bounded excerpt to Ollama on `127.0.0.1:11434`. Install [Ollama](https://ollama.com/download) and start it, then pull a local model. Qwen is the model used in this example. You can select another installed model with `--model`. No API key is required. The `scan` and `context` commands run without Ollama.

```sh
ollama pull qwen2.5-coder:7b
```

This example runs against a temporary JavaScript checkout using the bundled fixture. Run it from the OpenRemediate repository root with the CLI installed.

```sh
fixture=$(mktemp -d)
cp tests/fixtures/greeting.js "$fixture/"
git -C "$fixture" init -q
git -C "$fixture" add greeting.js
git -C "$fixture" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm "Add greeting fixture"
openremediate context "$fixture" --file greeting.js --start-line 1 --end-line 1 \
  --description "Change the default greeting to Welcome!" > "$fixture/context.json"
openremediate propose "$fixture/context.json" --provider ollama --model qwen2.5-coder:7b > "$fixture/proposal.json"
python -m json.tool "$fixture/proposal.json"
```

The versioned JSON records the base commit, path, provider, model, rationale, and either a unified diff or a manual-review reason. A diff can edit one existing file and must match complete lines in the supplied excerpt. Invalid responses exit `2` and write a diagnostic to stderr. The command leaves the checkout untouched. Save the JSON to review the proposal before applying anything.

Run the credential-free proposal check with `python3 -m unittest discover -s tests -p test_proposal.py`.

## Validate a saved proposal

Use the same fixture and saved proposal from the example above. The example check requires Node.js.

```sh
openremediate validate "$fixture" "$fixture/proposal.json" --check node -e '
  const source = require("node:fs").readFileSync("greeting.js");
  const uri = "data:text/javascript;base64," + source.toString("base64");
  import(uri).then(({ greeting }) => {
    console.log(greeting);
    process.exitCode = greeting === "Welcome!" ? 0 : 1;
  });
' > validation.json
python -m json.tool validation.json
```

Provide one executable and its arguments after `--check`. It runs directly in each disposable checkout, with a 60-second timeout per run. Use a check you trust. It runs with your local user permissions and must provide any runtime or dependencies it needs. The source checkout stays untouched, and replay uses the saved diff without contacting Ollama.

The JSON records the base commit, SHA-256 digest of the saved diff, patch application result, and both check outcomes. For this fixture, the base check prints `hello` and fails, and the patched check prints `Welcome!` and passes. A check can also report a launch error or timeout. Leave off `--check` for patch application only, which marks both behavior checks as omitted. If patch application fails, a supplied check still runs on the base and is skipped on the patched side.

Exit `0` means the patch applied and the patched check passed or was omitted. Exit `1` means patch application or the patched check failed, with details in the JSON. Exit `2` indicates invalid input or a setup error and prints a diagnostic to stderr.

### Recheck a scanner finding

Proposals made from scan findings carry the original rule ID, path, fingerprint, scan directory, and provenance. During validation, the `scanner` result replays the original scan directory in both disposable checkouts. Use the Semgrep version and bundled ruleset recorded in the proposal. Version or digest mismatches, scanner errors, and skipped source files are reported as scanner failures.

The base scan looks for the original fingerprint. The patched scan matches the same rule and file against the original finding’s source range projected through the applied diff. Match locations in the report show where the finding appears after a line shift. If the base finding cannot be confirmed, the patched result is unknown. Contributor reports and older proposals without scanner metadata skip this step and report the reason.

Check `scanner` separately from patch application and behavior checks. Scanner outcomes do not change the validation exit code. An absent finding means the original match was not reproduced by that scanner and ruleset.

Run the offline validation tests with `python3 -m unittest discover -s tests -p test_validation.py`.

### Export and replay a validation bundle

Add `--bundle` to save the original proposal, including its diff, alongside the validation report. Place `--bundle` before `--check` when supplying a behavior check.

```sh
openremediate validate "$fixture" "$fixture/proposal.json" --bundle validation-bundle.json
```

A recipient can replay the bundle from another checkout containing the recorded commit. Replay verifies the commit and diff digest and produces fresh patch, behavior-check, and scanner outcomes without Ollama. If the original validation recorded a command, the first invocation shows it under `recorded_check_command` and skips execution. Review it before opting in. The receiving machine needs the recorded scanner version, bundled ruleset, and any dependencies the check uses.

```sh
openremediate replay /path/to/second-checkout validation-bundle.json
openremediate replay /path/to/second-checkout validation-bundle.json --run-check
```

A digest mismatch or missing base commit exits `2` with a diagnostic.

## Intended workflow

1. **Scan a specific revision.** Run a pinned ruleset and produce a reproducible report with source locations and scanner metadata.
2. **Review findings in context.** Use nearby code and repository conventions to explain why a finding matters and identify cases that need manual review.
3. **Propose a focused patch.** Prefer predictable transformations for well-understood patterns and use AI assistance where repository context helps. Give the maintainer a unified diff and a rationale.
4. **Collect validation evidence.** Apply the patch in a disposable workspace, run relevant checks, and rescan. Report patch application, test results, and scanner results separately, including checks that were skipped or could not run.
5. **Hand the change to the maintainer.** Make the diff and evidence available for local review. An optional GitHub integration would let a maintainer approve opening a pull request with that material attached.

## Project direction

The local CLI gives maintainers a way to try the workflow on a small, clearly defined set of Python patterns. As it matures, OpenRemediate aims to provide reproducible reports, isolated validation, and benchmarks that measure finding quality, patch acceptance, and validation outcomes. Those results will guide which languages and rules to support and whether a shared service or web interface would help teams review findings together.
