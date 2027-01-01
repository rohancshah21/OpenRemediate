# CLI examples

[Overview](../README.md) · [Verification and replay](verification.md)

Run `openremediate COMMAND --help` for all options. Review only repositories you are authorized to assess. Keep generated reports outside the target checkout.

## Example from review to repair

This example uses a pinned Rich revision from a saved run. The CLI emits JSON, and the pinned revision keeps source citations stable.

```sh
url=https://github.com/Textualize/rich.git
openremediate review "$url" \
  --revision 19c67b9a3479841e9133bea94607c89ee931d3fc > review.json
python -m json.tool review.json
```

The model saw excerpts from 13 of 100 production files. It flagged [the truth check in Text.highlight_regex](https://github.com/Textualize/rich/blob/19c67b9a3479841e9133bea94607c89ee931d3fc/rich/text.py#L620). A callable can define `__bool__` to return `False` and still be a valid callback.

```diff
-            if style:
+            if callable(style) or style:
```

The independent check compared plain and wrapped callbacks, required exactly one invocation, and checked that absent and empty styles retained their behavior. It failed on the base and passed after the patch. Replay confirmed the result.

Model output can vary. Inspect the candidates before choosing an index. If index 0 is the intended finding and you have a trusted regression check outside the repository, run the following with its absolute path.

```sh
openremediate from-url "$url" --review-report review.json --finding-index 0 \
  --provider ollama --model qwen2.5-coder:7b --output-dir repair \
  --check python /absolute/path/to/check.py
```

Use a new output directory. Inspect `repair/proposal.json` for a diff or a manual-review reason. When validation runs, it also writes `repair/validation-bundle.json`. A successful process exit alone does not establish verification.

## Choose a starting point

- **Public URL.** `review URL` reviews API behavior using local Qwen by default. Use `--model` for another installed model or `--revision` for a full commit SHA.
- **Local checkout.** `openremediate review . --model qwen2.5-coder:7b` reads committed Python source. Use `--report scan.json` to merge a clean scan of the same checkout and commit. Local review supports `--check-evidence` and a choice of `--structured-context` or `--focused-context`.
- **Static analysis.** `openremediate scan . > scan.json` scans local files. `openremediate scan-url "$url" > scan.json` scans a public checkout. Use `--ref` to pin a revision. Add `--model qwen2.5-coder:7b` to `scan-url` for a model review alongside scanner findings.
- **Reported issue.** Replace the selection arguments in the example above with `--issue ISSUE_URL` or `--description "Describe the expected behavior"`. The CLI locates relevant code. To narrow a description, add `--file PATH --start-line N --end-line M`.

## Work with a saved finding

Use `openremediate triage scan.json --model qwen2.5-coder:7b` to rank scan findings. Choose a fingerprint from the report. For a URL scan, pass `--report scan.json --fingerprint "$fingerprint"` to `from-url` in place of the review selection.

For a local checkout, separate context collection from generation to inspect the source first.

```sh
openremediate context "$checkout" --report scan.json \
  --fingerprint "$fingerprint" > context.json
openremediate propose context.json --provider ollama \
  --model qwen2.5-coder:7b > proposal.json
```

To import an external Python diagnostic, use `--sarif report.sarif --revision COMMIT --result-id 0:0` instead of the report and fingerprint. Confirm the run and result indices before selecting.

Context can include callers, helpers and tests. To authorize changes to related Python files included in the excerpts, repeat `--allow-file PATH` up to twice on `propose` or `from-url`.
