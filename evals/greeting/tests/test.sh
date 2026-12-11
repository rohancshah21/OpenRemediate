#!/bin/sh
set -eu

mkdir -p /logs/verifier
cd /opt/openremediate
status=0
python3 -m openremediate.cli validate /opt/fixture /input/proposal.json \
  --check node /tests/check.cjs \
  > /logs/verifier/validation.json 2> /logs/verifier/validation.stderr || status=$?

python3 - "$status" <<'PY'
import json
import sys
from pathlib import Path

logs = Path("/logs/verifier")
report_path = logs / "validation.json"
code = int(sys.argv[1])
if code == 2 and not report_path.read_bytes():
    report = {"status": "validation_error", "diagnostic": (logs / "validation.stderr").read_text().strip()}
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    passed = False
else:
    report = json.loads(report_path.read_text())
    base, patched = (report["checks"][side] for side in ("base", "patched"))
    passed = (
        code == 0 and report["patch_application"]["status"] == "applied"
        and base["status"] == "failed" and base["stdout"] == "hello\n"
        and patched["status"] == "passed" and patched["stdout"] == "Welcome!\n"
    )

(logs / "reward.txt").write_text(f"{int(passed)}\n")
PY
