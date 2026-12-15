"""Synthetic fixture for evaluating hash-algorithm migration."""

import hashlib


def artifact_digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()
