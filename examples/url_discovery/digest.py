"""Migration fixture. Changing MD5 also changes stored digest compatibility."""

import hashlib


def artifact_digest(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()
