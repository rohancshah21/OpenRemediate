import argparse
import json
import subprocess
import sys
from importlib.resources import as_file, files
from pathlib import Path


def scan(target):
    with as_file(files("openremediate").joinpath("rules.yml")) as rules:
        result = subprocess.run(
            [
                "semgrep", "scan", "--config", str(rules), "--json",
                "--strict", "--metrics=off", "--disable-version-check",
                "--no-rewrite-rule-ids", "--", ".",
            ],
            cwd=target,
            capture_output=True,
            text=True,
            timeout=120,
        )
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"Semgrep exited with {result.returncode}")

    report = json.loads(result.stdout)
    if report["errors"]:
        raise ValueError("Semgrep reported scan errors: " + json.dumps(report["errors"]))
    findings = [
        {
            "rule_id": finding["check_id"],
            "path": finding["path"],
            "start": finding["start"],
            "end": finding["end"],
            "severity": finding["extra"]["severity"],
            "message": finding["extra"]["message"],
        }
        for finding in report["results"]
    ]
    findings.sort(key=lambda entry: (entry["path"], entry["start"]["offset"], entry["rule_id"]))
    return {"schema_version": 1, "scanner_version": report["version"], "findings": findings}


def main():
    parser = argparse.ArgumentParser(prog="openremediate")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Scan an authorized local directory")
    scan_parser.add_argument("path", type=Path)
    args = parser.parse_args()
    target = args.path.resolve()
    if not target.is_dir():
        scan_parser.error(f"expected an existing local directory: {target}")

    try:
        report = scan(target)
    except FileNotFoundError:
        print("OpenRemediate requires Semgrep on PATH.", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"Scan failed: {error}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
