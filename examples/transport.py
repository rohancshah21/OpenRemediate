"""TLS test fixture only. Certificate checks are intentionally disabled."""

import ssl


def tls_context():
    return ssl._create_unverified_context()
