"""Read Git-tracked Cargo lockfiles with OSV-Scanner in an isolated directory."""

import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from .rescan import SCAN_ERRORS
from .scanner import finding_fingerprint


class CargoAdvisoryScan:
    def run(self, checkout, tracked):
        lockfiles = [path for path in tracked if Path(path).name == "Cargo.lock"]
        evidence = {"analyzer": "osv-scanner", "ecosystem": "crates.io", "lockfiles": lockfiles}
        if not lockfiles:
            return {**evidence, "status": "unsupported", "reason": "No tracked Cargo.lock files."}, []
        try:
            return self._scan(checkout.resolve(), lockfiles, evidence)
        except SCAN_ERRORS as error:
            return {**evidence, "status": "failed", "diagnostic": str(error)}, []

    def _scan(self, checkout, lockfiles, evidence):
        executable = shutil.which("osv-scanner")
        if executable is None:
            raise ValueError("Cargo advisory discovery requires OSV-Scanner 2.x on PATH.")
        executable = str(Path(executable).absolute())
        probe = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, timeout=10,
        )
        if probe.returncode or not probe.stdout.strip():
            raise ValueError(probe.stderr.strip() or "Could not determine the OSV-Scanner version.")
        version = probe.stdout.splitlines()[0]
        if not version.startswith("osv-scanner version: 2."):
            raise ValueError(f"Expected OSV-Scanner 2.x, found {version}.")
        evidence["scanner_version"] = version.split(": ", 1)[1]
        with TemporaryDirectory(prefix="openremediate-cargo-audit-") as directory:
            workspace = Path(directory)
            lock_paths = {}
            for index, path in enumerate(lockfiles):
                source = checkout / path
                if source.resolve() != source or not source.is_file() or source.stat().st_size > 8 * 1024 * 1024:
                    raise ValueError(f"Cannot audit a non-regular or oversized lockfile: {path}")
                copy = workspace / str(index) / "Cargo.lock"
                copy.parent.mkdir()
                shutil.copyfile(source, copy)
                lock_paths[copy.resolve()] = path
            config = workspace / "scanner.toml"
            config.touch()
            result = subprocess.run(
                [executable, "scan", "source", "--format", "json", "--no-resolve", "--no-call-analysis", "rust",
                 "--config", str(config), *(arg for path in lock_paths for arg in ("--lockfile", str(path)))],
                cwd=workspace, capture_output=True, text=True, timeout=120,
            )
            if result.returncode not in {0, 1}:
                raise ValueError(result.stderr.strip()[-2000:] or f"OSV-Scanner exited with status {result.returncode}.")
            report = json.loads(result.stdout)
            findings = {}
            for audit in report["results"] or []:
                path = lock_paths[Path(audit["source"]["path"]).resolve()]
                for package in audit["packages"]:
                    details = package["package"]
                    for vulnerability in package.get("vulnerabilities", []):
                        advisory = vulnerability["id"]
                        key = finding_fingerprint(advisory, path, details["name"], details["version"])
                        findings[key] = {
                            "kind": "dependency", "analyzer": "osv-scanner", "fingerprint": key,
                            "rule_id": advisory, "advisory": advisory, "path": path,
                            "package": details["name"], "resolved_version": details["version"],
                            "ecosystem": details["ecosystem"],
                            "message": vulnerability.get("summary") or advisory,
                        }
            if result.returncode == 1 and not findings:
                raise ValueError(result.stderr.strip()[-2000:] or "OSV-Scanner failed to report findings.")
        return {**evidence, "status": "completed", "advisory_source": "OSV"}, list(findings.values())
