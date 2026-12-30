"""Fetch Semgrep's maintained Python pack and cache exact bytes for replay."""

import hashlib
import os
import re
import subprocess
from contextlib import ExitStack
from pathlib import Path
from tempfile import NamedTemporaryFile

PUBLIC_PROFILE = "p/python"
PACK_URL = "https://semgrep.dev/c/p/python"
MAX_RULESET_BYTES = 8 * 1024 * 1024


class PublicSourceProfile:
    def config(self, expected=None):
        expected = expected or os.environ.get("OPENREMEDIATE_RULESET_SHA256")
        if expected is not None and not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise ValueError("Expected a SHA-256 digest for the Python ruleset.")
        cache = Path(os.environ.get("OPENREMEDIATE_RULE_CACHE", Path.home() / ".cache/openremediate/rules"))
        cache.mkdir(parents=True, exist_ok=True)
        if expected is not None:
            cached = cache / f"{expected}.yml"
            if cached.is_file():
                with cached.open("rb") as stream:
                    raw = stream.read(MAX_RULESET_BYTES + 1)
                if hashlib.sha256(raw).hexdigest() != expected:
                    raise ValueError(f"Cached Python ruleset digest mismatch: {expected}")
                return cached, expected

        raw = self._download()
        digest = hashlib.sha256(raw).hexdigest()
        if expected is not None and digest != expected:
            raise ValueError(f"Recorded Python ruleset {expected} is unavailable in the cache and registry.")
        cached = cache / f"{digest}.yml"
        self._store(cached, raw)
        return cached, digest

    @staticmethod
    def _download():
        result = subprocess.run(
            ["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
             "--proto", "=https", "--proto-redir", "=https", "--max-time", "30",
             "--max-filesize", str(MAX_RULESET_BYTES), "--", PACK_URL],
            capture_output=True, timeout=35, check=False,
        )
        if result.returncode:
            diagnostic = result.stderr.decode(errors="replace").strip()
            raise ValueError(f"Cannot retrieve Semgrep Python ruleset: {diagnostic}")
        return result.stdout

    @staticmethod
    def _store(destination, raw):
        """Replace the cache entry only after the complete file has closed."""
        with ExitStack() as cleanup:
            with NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
                temporary = Path(stream.name)
                cleanup.callback(temporary.unlink, missing_ok=True)
                stream.write(raw)
            temporary.replace(destination)
