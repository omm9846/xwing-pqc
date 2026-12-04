"""Public image-context fingerprinting for XWing.

This module hashes exact file bytes as public, reproducible context. It is
intentionally not an entropy source and must never replace OS randomness.
"""
import hashlib
import os

DOMAIN = b"XWing/ImageContext/v1\x00"
CHUNK_SIZE = 1024 * 1024


def fingerprint_file(path):
    """Return a lowercase SHA3-256 fingerprint of a file's exact bytes."""
    digest = hashlib.sha3_256()
    digest.update(DOMAIN)
    with open(os.fspath(path), "rb") as source:
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()
