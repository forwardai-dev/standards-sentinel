"""Ed25519 signing over canonical bytes. Offline, local keys, no PKI dependency.

The demo key is derived from a fixed seed (`SENTINEL_KEY_SEED`, default 42) so evidence
signatures are byte-stable across runs — tests can assert on exact signature hex, and
the demo can show the same diff always producing the same signed record. A `to_pem` /
`from_pem` path is included for the production path (a real persistent, non-reproducible
key). Pattern is a direct port of ForwardAI AAH's `audit/signer.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class Signer(Protocol):
    def sign(self, data: bytes) -> str: ...

    @property
    def public_key_hex(self) -> str: ...


@dataclass
class Ed25519Signer:
    """Ed25519 implementation of the signing protocol."""

    _private: Ed25519PrivateKey

    @classmethod
    def generate(cls, seed: int | None = None) -> "Ed25519Signer":
        """Generate a signer. With `seed`, the key is fully deterministic (demo/tests)."""
        if seed is not None:
            raw = (seed % (2**256)).to_bytes(32, "big", signed=False)
            return cls(Ed25519PrivateKey.from_private_bytes(raw))
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> "Ed25519Signer":
        """Load a persistent signer from a PKCS8 PEM private key (the production path)."""
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(pem, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("not an Ed25519 private key")
        return cls(key)

    def to_pem(self) -> bytes:
        """Serialize the private key to unencrypted PKCS8 PEM (write to a mode-600 file)."""
        from cryptography.hazmat.primitives import serialization

        return self._private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def sign(self, data: bytes) -> str:
        """Sign bytes with the Ed25519 private key; return the signature as hex."""
        return self._private.sign(data).hex()

    @property
    def public_key_hex(self) -> str:
        """Return the public key as hex."""
        from cryptography.hazmat.primitives import serialization

        raw = self._private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw.hex()


class Ed25519Verifier:
    """Ed25519 implementation of the verification protocol."""

    def verify(self, data: bytes, signature_hex: str, public_key_hex: str) -> bool:
        """Return True if `signature_hex` is a valid Ed25519 signature of `data`
        under `public_key_hex`."""
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            pub.verify(bytes.fromhex(signature_hex), data)
            return True
        except (InvalidSignature, ValueError):
            return False
