# OpenRemediate

OpenRemediate is a local CLI for maintainers reviewing static-analysis findings. The first milestone reports candidate findings as JSON from one bundled Python rule.

## Quickstart

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . semgrep
openremediate scan examples
```

The example run should report one candidate in `formatted_query.py`. The supported pattern is a formatted string passed directly to a cursor’s `execute` method following a local cursor assignment. Review each match in context. Scan your own code or an authorized checkout. A completed scan exits with status 0, including scans with findings. A failed scan exits with status 2.

## Next milestone

Record the source revision and ruleset digest, then add a reviewable patch proposal for the supported pattern and a clear manual-review outcome for ambiguous findings.
