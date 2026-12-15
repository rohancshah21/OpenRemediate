import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from .analyzer import TrustedAnalyzer
from .mypy_report import mypy_diagnostics


MYPY_VERSION = "1.18.2"
MYPY_CONFIG = (
    "--config-file=", "--python-version=3.11", "--platform=linux",
    "--follow-imports=skip", "--no-site-packages", "--check-untyped-defs",
    "--no-incremental", "--cache-dir=/dev/null", "--output=json",
)


class MypyRescan(TrustedAnalyzer):
    """Check one Python file in isolation using pinned mypy and its bundled stubs."""

    name = label = "mypy"
    rule = "return-value"
    version = MYPY_VERSION
    configuration = MYPY_CONFIG
    suppression = re.compile(r"#\s*(?:type\s*:\s*ignore\b|mypy\s*:)", re.IGNORECASE)
    env_prefixes = ("MYPY_", "PYTHON")
    requires_behavior_check = True

    def matches_version(self, output):
        return re.fullmatch(rf"mypy {re.escape(self.version)}(?: \(compiled: (?:yes|no)\))?", output)

    def _scan(self, executable, checkout, path):
        _, raw = self.source(checkout, path)
        with TemporaryDirectory(prefix="openremediate-mypy-") as directory:
            isolated = Path(directory).resolve()
            source = isolated / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(raw)
            result = subprocess.run(
                [executable, *self.configuration, "--", str(source)],
                cwd=isolated, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
            )
        if result.returncode not in {0, 1}:
            diagnostic = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()[-2000:]
            raise ValueError(diagnostic or f"mypy exited with status {result.returncode}.")
        findings = []
        for item in mypy_diagnostics(result.stdout):
            if item["severity"] == "note":
                continue
            if (isolated / item["file"]).resolve() != source:
                raise ValueError("mypy reported a diagnostic outside the checked file.")
            position = {"line": item["line"], "col": item["column"] + 1}
            findings.append(self.diagnostic(path, item["code"], item["message"], position, position))
        if bool(findings) != (result.returncode == 1):
            raise ValueError("mypy returned an inconsistent diagnostic exit status.")
        return findings
