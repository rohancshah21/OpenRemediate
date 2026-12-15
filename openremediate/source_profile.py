"""Pinned Semgrep Community rules fetched directly from their upstream publisher."""

import hashlib
import os
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory


PUBLIC_PROFILE = "semgrep-community-v1"
RULE_REVISION = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"
RULE_FILES = (
    ("python/lang/security/unverified-ssl-context.yaml", "ff0e5b9f6cd95f5247a9242d16a398162b18945f4cda11587ed965e3c663abfe"),
    ("python/lang/security/deserialization/avoid-pyyaml-load.yaml", "a1ae4abf7e9476d4a440236d2d8743263e7fb39e1c68f2680467cbc66b3f7431"),
    ("python/lang/security/audit/network/disabled-cert-validation.yaml", "6b3c74d269a97818065d42d916c748b2b01f5f85c81d877b85f8908fd923247f"),
    ("python/lang/security/deserialization/pickle.yaml", "ef221e31f87f24b5889c08e22e80ae176e0209c4099e822120904ed99d61a7e7"),
    ("python/lang/security/insecure-hash-algorithms-md5.yaml", "e8a898841202c02d986b4931e3f4550fced6056f310e6069bf41720a96937580"),
    ("python/lang/security/audit/dangerous-subprocess-use-audit.yaml", "50f69dc35f47e405633559f54fc2b3bd344707221742400e74b1c902c1f76faa"),
    ("javascript/lang/security/detect-eval-with-expression.yaml", "3b8fe2524b094c72c34aaa6d21b0408ffdac2471a335125cf726993253777951"),
    ("javascript/lang/security/detect-disable-mustache-escape.yaml", "8d6d81249121230be2d11fd7a2cce2ce23837520f8e0fc1df45868ec159edb09"),
    ("javascript/lang/security/detect-pseudoRandomBytes.yaml", "d3c2b2168e6b1efdfc305a783387634e3ead8e0db6d4bdd3417381e177da4058"),
)
SOURCE_LANGUAGES = {".py": "python", ".pyi": "python", ".js": "javascript", ".jsx": "javascript",
                    ".mjs": "javascript", ".cjs": "javascript",
                    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript"}


class PublicSourceProfile:
    @contextmanager
    def configs(self, bundled):
        with TemporaryDirectory(prefix="openremediate-rules-") as directory:
            paths = [bundled]
            digest = hashlib.sha256(bundled.read_bytes())
            cache_value = os.environ.get("OPENREMEDIATE_RULE_CACHE")
            cache = Path(cache_value).resolve() if cache_value else None
            if cache is not None:
                cache.mkdir(parents=True, exist_ok=True)
            for rule, expected in RULE_FILES:
                cached = cache / expected if cache is not None else None
                if cached is not None and cached.is_file():
                    with cached.open("rb") as stream:
                        raw = stream.read(524289)
                else:
                    url = f"https://raw.githubusercontent.com/semgrep/semgrep-rules/{RULE_REVISION}/{rule}"
                    result = subprocess.run(
                        ["curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
                         "--max-time", "15", "--max-filesize", "524288", "--", url],
                        capture_output=True, timeout=20,
                    )
                    if result.returncode:
                        diagnostic = result.stderr.decode(errors="replace").strip()
                        raise ValueError(f"Cannot retrieve pinned rule {rule}: {diagnostic}")
                    raw = result.stdout
                if hashlib.sha256(raw).hexdigest() != expected:
                    raise ValueError(f"Pinned upstream rule digest mismatch: {rule}")
                if cached is not None and not cached.exists():
                    with NamedTemporaryFile(dir=cache, delete=False) as stream:
                        temporary = Path(stream.name)
                        try:
                            stream.write(raw)
                            stream.close()
                            temporary.replace(cached)
                        finally:
                            temporary.unlink(missing_ok=True)
                digest.update(bytes.fromhex(expected))
                path = Path(directory) / Path(rule).name
                path.write_bytes(raw)
                paths.append(path)
            yield paths, digest.hexdigest()
