"""Synthetic fixture for discovering disabled certificate verification."""

import ssl


def tls_context():
    return ssl._create_unverified_context()
