"""Run the installed scanner against the examples with Semgrep 1.187.0."""

import json
import os
import shutil
import subprocess
import venv
from pathlib import Path
from tempfile import TemporaryDirectory


SEMGREP_VERSION = "1.187.0"


def scan(cli, target, env):
    return subprocess.run(
        [str(cli), "scan", str(target)],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )


def read_report(result):
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def main():
    checkout = Path.cwd()
    with TemporaryDirectory(prefix="openremediate-check-") as directory:
        temp = Path(directory)
        environment = temp / "venv"
        venv.create(environment, with_pip=True)
        bin_dir = environment / "bin"
        subprocess.run(
            [
                str(bin_dir / "python"), "-m", "pip", "install", "--quiet",
                "--disable-pip-version-check", str(checkout), f"semgrep=={SEMGREP_VERSION}",
            ],
            check=True,
        )
        env = {**os.environ, "PATH": os.pathsep.join((str(bin_dir), os.environ["PATH"]))}
        cli = bin_dir / "openremediate"
        examples = checkout / "examples"

        first = read_report(scan(cli, examples, env))
        assert first["schema_version"] == 2, first
        assert first["provenance"]["scanner_version"] == SEMGREP_VERSION, first
        assert [finding["path"] for finding in first["findings"]] == ["formatted_query.py"], first
        assert first["findings"][0]["fingerprint"], first
        second = read_report(scan(cli, examples, env))
        assert second == first, (first, second)

        bound_only = temp / "bound-only"
        bound_only.mkdir()
        shutil.copy2(examples / "bound_query.py", bound_only)
        clean = read_report(scan(cli, bound_only, env))
        assert clean["findings"] == [], clean

        failure_bin = temp / "failure-bin"
        failure_bin.mkdir()
        failing_scanner = failure_bin / "semgrep"
        diagnostic = "verification: simulated Semgrep failure"
        failing_scanner.write_text(f"#!/bin/sh\nprintf '%s\\n' '{diagnostic}' >&2\nexit 1\n")
        failing_scanner.chmod(0o755)
        failure_env = {**env, "PATH": os.pathsep.join((str(failure_bin), env["PATH"]))}
        failed = scan(cli, examples, failure_env)
        assert failed.returncode == 2 and not failed.stdout, failed
        assert diagnostic in failed.stderr, failed

    print("Scanner verification passed.")


if __name__ == "__main__":
    main()
