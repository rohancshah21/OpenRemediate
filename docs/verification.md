# Verification and replay

[Overview](../README.md) · [CLI examples](cli.md)

Validate a saved proposal in disposable checkouts and export a bundle.

```sh
openremediate validate "$checkout" proposal.json --bundle bundle.json \
  --check python /absolute/path/to/check.py
```

Use a new bundle path. Put the trusted check and its arguments last. Inspect `verification.status` and its reasons in the JSON report.

- **Scanner findings** require a matching Semgrep rerun that confirms the original finding cleared, detects no new findings in scope, and sees no added suppression. A supplied behavior check must pass on the patch.
- **Model-only findings** require an independent behavior check that fails on the base revision and passes with the patch.
- **Imported SARIF findings** retain the original analyzer identity. Reports mark analyzer verification unavailable.

Replay verifies the saved base commit and diff digest, then reruns validation. It works with Ollama stopped. Review the recorded check before opting in with `--run-check`.

```sh
openremediate replay "$checkout" bundle.json
openremediate replay "$checkout" bundle.json --run-check
```

Scanner replay uses the recorded ruleset digest. The ruleset cache defaults to `~/.cache/openremediate/rules`. Set `OPENREMEDIATE_RULE_CACHE` to override it.

With GitHub CLI authenticated, run `openremediate publish bundle.json` to review the target, exact diff, and validation evidence. Type `publish` to approve a draft PR. A retry returns the existing open PR. Use `--same-repo` to push a branch to a repository where you have write access.
