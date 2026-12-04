"""Hashing helpers: streaming SHA-256 and Shannon entropy."""

import hashlib
import math
from collections import Counter

CHUNK_SIZE = 1024 * 1024  # 1 MiB; keeps memory flat for very large files


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 digest of a file, read in chunks.

    Raises OSError (PermissionError, FileNotFoundError, ...) to the caller so
    the scanner can record the failure instead of crashing.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 .. 8.0). Empty data -> 0.0."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())
