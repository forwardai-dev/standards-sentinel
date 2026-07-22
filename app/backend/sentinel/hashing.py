"""SHA-256 content hashing over canonical bytes."""

from __future__ import annotations

import hashlib

from .canonical import canonical_bytes


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def content_hash_hex(obj) -> str:
    """SHA-256 hex digest over the canonical JSON serialization of obj."""
    return sha256_hex(canonical_bytes(obj))
