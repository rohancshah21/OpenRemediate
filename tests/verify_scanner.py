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


def verify_context(cli, checkout, temp, env, scan_report):
    report_file = temp / "scan.json"
    report_file.write_text(json.dumps(scan_report))
    fingerprint = scan_report["findings"][0]["fingerprint"]

    def context(target, *args):
        return subprocess.run(
            [str(cli), "context", str(target), *args],
            capture_output=True, text=True, env=env, timeout=120,
        )

    scanner = read_report(context(
        checkout / "examples/url_discovery", "--report", str(report_file), "--fingerprint", fingerprint,
    ))
    assert scanner["revision"] == scan_report["provenance"]["commit_sha"], scanner
    assert scanner["finding"]["fingerprint"] == fingerprint, scanner
    assert scanner["finding"]["path"] == "examples/url_discovery/digest.py", scanner
    assert any(line["line"] == 7 and "hashlib.md5" in line["text"] for line in scanner["excerpts"])

    fixture = temp / "python-repo"
    fixture.mkdir()
    source = fixture / "greeting.py"
    source.write_text("greeting = 'hello'\n")
    for args in (
        ("init", "-q"),
        ("add", "greeting.py"),
        ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture"),
    ):
        subprocess.run(["git", *args], cwd=fixture, env=env, check=True)

    # Context comes from HEAD even when the working copy has changed.
    source.write_text("greeting = 'local edit'\n")
    details = ("--start-line", "1", "--end-line", "1", "--description", "Make the greeting configurable.")
    manual = read_report(context(fixture, "--file", "greeting.py", *details))
    assert manual.keys() == scanner.keys()
    assert manual["finding"].keys() == scanner["finding"].keys()
    assert manual["finding"]["origin"] == "manual"
    assert manual["excerpts"] == [
        {"line": 1, "text": "greeting = 'hello'", "truncated": False},
    ]
    for path, diagnostic in (
        ("../outside.py", "inside the checkout"),
        ("missing.py", "Source is missing"),
    ):
        failed = context(fixture, "--file", path, *details)
        assert failed.returncode == 2 and not failed.stdout and diagnostic in failed.stderr, failed


def verify_rescan(cli, checkout, temp, env, scan_report):
    report_path = temp / "rescan-input.json"
    report_path.write_text(json.dumps(scan_report))
    fingerprint = scan_report["findings"][0]["fingerprint"]
    context = read_report(subprocess.run(
        [str(cli), "context", str(checkout / "examples/url_discovery"), "--report", str(report_path),
         "--fingerprint", fingerprint],
        capture_output=True, text=True, env=env, timeout=120,
    ))
    metadata = context["scan_finding"]
    assert metadata["path"] == "examples/url_discovery/digest.py" and metadata["scan_root"] == "examples/url_discovery"
    expected_provenance = dict(scan_report["provenance"])
    expected_provenance.pop("files_scanned")
    expected_provenance.pop("scan_root")
    assert metadata["provenance"] == expected_provenance

    original = next(line["text"] for line in context["excerpts"] if line["line"] == 7)
    fixed = original.replace("hashlib.md5", "hashlib.sha256")
    proposal_path = temp / "hash-proposal.json"
    header = "--- a/examples/url_discovery/digest.py\n+++ b/examples/url_discovery/digest.py\n"

    def validate(diff, environment, *args):
        proposal_path.write_text(json.dumps({
            "schema_version": 1, "base_commit": context["revision"], "path": metadata["path"],
            "finding_origin": "scanner", "scan_finding": metadata, "diff": header + diff,
        }))
        return read_report(subprocess.run(
            [str(cli), "validate", str(checkout), str(proposal_path), *args],
            capture_output=True, text=True, env=environment, timeout=360,
        ))

    fix_diff = f"@@ -7 +7 @@\n-{original}\n+{fixed}\n"
    fixed_report = validate(fix_diff, env)
    assert fixed_report["patch_application"]["status"] == "applied", fixed_report
    assert fixed_report["scanner"]["base"]["status"] == "present", fixed_report
    assert fixed_report["scanner"]["patched"]["status"] == "absent", fixed_report
    assert fixed_report["scanner"]["new_findings"] == [], fixed_report
    assert fixed_report["verification"] == {"status": "verified", "reasons": []}, fixed_report

    shifted = validate(f"@@ -7 +7,2 @@\n+    # Preserve the current digest.\n {original}\n", env)
    assert shifted["scanner"]["patched"]["status"] == "present", shifted
    assert shifted["scanner"]["patched"]["matches"][0]["start"]["line"] == 8, shifted
    assert shifted["scanner"]["new_findings"] == [], shifted
    assert shifted["verification"]["status"] == "unverified", shifted
    assert any("persists" in reason for reason in shifted["verification"]["reasons"]), shifted

    suppressed = validate(f"@@ -7 +7 @@\n-{original}\n+{original}  # nosemgrep\n", env)
    assert suppressed["scanner"]["patched"]["status"] == "present", suppressed
    assert suppressed["verification"]["status"] == "unverified", suppressed
    assert any("suppression" in reason for reason in suppressed["verification"]["reasons"]), suppressed

    fixed_with_suppression = validate(f"@@ -7 +7 @@\n-{original}\n+{fixed}  # nosemgrep\n", env)
    assert fixed_with_suppression["scanner"]["patched"]["status"] == "absent", fixed_with_suppression
    assert fixed_with_suppression["verification"]["status"] == "unverified", fixed_with_suppression
    assert any("suppression" in reason for reason in fixed_with_suppression["verification"]["reasons"])

    new_match = validate(
        "@@ -5,3 +5,6 @@\n+def another(payload):\n"
        f"+{original}\n+\n"
        " \n def artifact_digest(payload: bytes) -> str:\n"
        f"-{original}\n+{fixed}\n", env,
    )
    assert new_match["scanner"]["patched"]["status"] == "absent", new_match
    assert len(new_match["scanner"]["new_findings"]) == 1, new_match
    assert new_match["verification"]["status"] == "unverified", new_match
    assert any("new findings" in reason for reason in new_match["verification"]["reasons"]), new_match

    failure_bin = temp / "rescan-failure"
    failure_bin.mkdir()
    scanner = failure_bin / "semgrep"
    scanner.write_text(
        f'#!/bin/sh\nif [ "$1" = --version ]; then echo {SEMGREP_VERSION}; exit 0; fi\n'
        'echo "simulated rescan failure" >&2\nexit 1\n'
    )
    scanner.chmod(0o755)
    failed = validate(fix_diff, {**env, "PATH": os.pathsep.join((str(failure_bin), env["PATH"]))})
    assert failed["patch_application"]["status"] == "applied", failed
    assert failed["scanner"]["status"] == "failed", failed
    for side in ("base", "patched"):
        assert "simulated rescan failure" in failed["scanner"][side]["diagnostic"], failed


    bundle_path = temp / "validation-bundle.json"
    check = [
        str(cli.with_name("python")), "-c",
        "from pathlib import Path; import sys; "
        "sys.exit(0 if 'hashlib.sha256' in Path('examples/url_discovery/digest.py').read_text() else 1)",
    ]
    exported = validate(fix_diff, env, "--bundle", str(bundle_path), "--check", *check)
    bundle = json.loads(bundle_path.read_text())
    assert bundle["proposal"] == json.loads(proposal_path.read_text()), bundle
    assert bundle["validation"] == exported, bundle

    recipient = temp / "recipient"
    subprocess.run(["git", "clone", "-q", "--", str(checkout), str(recipient)], check=True)

    def replay(target, bundle_file, *args):
        return subprocess.run(
            [str(cli), "replay", str(target), str(bundle_file), *args],
            capture_output=True, text=True, env=env, timeout=360,
        )

    preview = read_report(replay(recipient, bundle_path))
    assert preview["recorded_check_command"] == check and preview["check_command"] is None, preview
    assert {item["status"] for item in preview["checks"].values()} == {"skipped"}, preview
    assert preview["patch_application"]["status"] == "applied", preview
    assert preview["scanner"]["patched"]["status"] == "absent", preview
    assert preview["recorded_verification"]["status"] == "verified", preview
    assert preview["verification"]["status"] == "unverified", preview
    assert any("required behavior check" in reason for reason in preview["verification"]["reasons"]), preview

    replayed = read_report(replay(recipient, bundle_path, "--run-check"))
    assert replayed["patch_application"] == exported["patch_application"], replayed
    assert replayed["checks"] == exported["checks"], replayed
    assert replayed["scanner"] == exported["scanner"], replayed
    assert replayed["verification"] == exported["verification"] == replayed["recorded_verification"], replayed
    assert replayed["checks"]["base"]["status"] == "failed", replayed
    assert replayed["checks"]["patched"]["status"] == "passed", replayed
    assert not subprocess.check_output(["git", "-C", str(recipient), "status", "--porcelain"])

    legacy = temp / "legacy-bundle.json"
    bundle["validation"].pop("verification")
    legacy.write_text(json.dumps(bundle))
    old = read_report(replay(recipient, legacy, "--run-check"))
    assert old["recorded_verification"]["status"] == "unavailable", old
    assert old["verification"]["status"] == "verified", old

    tampered = temp / "tampered-bundle.json"
    bundle["proposal"]["diff"] += "\n"
    tampered.write_text(json.dumps(bundle))
    rejected = replay(recipient, tampered, "--run-check")
    assert rejected.returncode == 2 and not rejected.stdout and "diff digest" in rejected.stderr, rejected

    empty_repo = temp / "empty-repo"
    empty_repo.mkdir()
    subprocess.run(["git", "init", "-q", str(empty_repo)], check=True)
    unavailable = replay(empty_repo, bundle_path, "--run-check")
    assert unavailable.returncode == 2 and not unavailable.stdout, unavailable
    assert f"Base commit {bundle['base_commit']} is unavailable" in unavailable.stderr, unavailable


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
        examples = checkout / "examples/url_discovery"

        first = read_report(scan(cli, examples, env))
        assert first["schema_version"] == 2, first
        assert first["provenance"]["scanner_version"] == SEMGREP_VERSION, first
        assert [finding["path"] for finding in first["findings"]] == ["digest.py"], first
        assert first["findings"][0]["fingerprint"], first
        env["OPENREMEDIATE_RULESET_SHA256"] = first["provenance"]["ruleset_sha256"]
        second = read_report(scan(cli, examples, env))
        assert second == first, (first, second)
        verify_context(cli, checkout, temp, env, first)
        verify_rescan(cli, checkout, temp, env, first)

        bound_only = temp / "bound-only"
        bound_only.mkdir()
        (bound_only / "clean.py").write_text("answer = 42\n")
        clean = read_report(scan(cli, bound_only, env))
        assert clean["findings"] == [], clean

        mixed = temp / "mixed"
        mixed.mkdir()
        shutil.copy2(examples / "digest.py", mixed)
        (mixed / "transport.py").write_text(
            "import ssl\n\ndef context():\n    return ssl._create_unverified_context()\n"
        )
        (mixed / "ignore.js").write_text("// Non-Python fixture\n")
        discovered = read_report(scan(cli, mixed, env))
        assert len({finding["rule_id"] for finding in discovered["findings"]}) >= 2, discovered
        assert {Path(path).suffix for path in discovered["provenance"]["files_scanned"]} == {".py"}, discovered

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

    print("Scanner, finding context, rescan, and bundle replay verification passed.")


if __name__ == "__main__":
    main()
