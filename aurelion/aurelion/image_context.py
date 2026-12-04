"""Public image-context fingerprinting and random catalogue selection.

Image bytes are public, reproducible context only. They are never an entropy
source and never replace the operating system CSPRNG.
"""
import hashlib
import os
import secrets

DOMAIN = b"XWing/ImageContext/v1\x00"
CHUNK_SIZE = 1024 * 1024
MAX_IMAGE_BYTES = 25 * 1024 * 1024

_IMAGE_SIGNATURES = {
    ".jpg": lambda head: head.startswith(b"\xff\xd8\xff"),
    ".jpeg": lambda head: head.startswith(b"\xff\xd8\xff"),
    ".png": lambda head: head.startswith(b"\x89PNG\r\n\x1a\n"),
    ".gif": lambda head: head.startswith((b"GIF87a", b"GIF89a")),
    ".webp": lambda head: len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP",
}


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


def select_random_image(directory):
    """Choose a valid, bounded image file from a local curated catalogue.

    Selection uses the OS-backed secrets module. This selection is for
    convenience only; it does not contribute entropy to any encryption key.
    """
    root = os.path.abspath(os.fspath(directory))
    if not os.path.isdir(root):
        raise ValueError("image catalogue must be a directory")

    candidates = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                if entry.name.startswith(".") or entry.is_symlink():
                    continue
                suffix = os.path.splitext(entry.name)[1].lower()
                validator = _IMAGE_SIGNATURES.get(suffix)
                if validator is None or not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                    if size <= 0 or size > MAX_IMAGE_BYTES:
                        continue
                    with open(entry.path, "rb") as image:
                        header = image.read(12)
                    if validator(header):
                        candidates.append(os.path.abspath(entry.path))
                except OSError:
                    continue
    except OSError as error:
        raise ValueError("cannot read image catalogue") from error

    candidates.sort()
    if not candidates:
        raise ValueError("image catalogue contains no supported image files (JPEG, PNG, GIF or WebP)")
    return secrets.choice(candidates)
