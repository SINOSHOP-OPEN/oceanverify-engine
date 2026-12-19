"""OVE-17 pluggable signature providers (V1.2.5).

Python's standard library provides SHA-256 and HMAC but no Ed25519 or other
public-key signature primitive. Rather than re-implement or mislabel a
cryptographic scheme, the engine accepts any provider object implementing the
protocol below. An asymmetric provider (for example backed by a vetted library
in a private environment) can be registered at runtime with
``register_provider``; until then verification of such a scheme returns BLOCKED.

The only built-in provider is HMAC-SHA256, explicitly typed SYMMETRIC_MAC.
A valid MAC proves possession of the shared key; it is not a digital signature
and provides no public verifiability or non-repudiation.
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Protocol, runtime_checkable


@runtime_checkable
class SignatureProvider(Protocol):
    """Provider contract: scheme metadata plus sign/verify over raw bytes."""

    scheme: str
    kind: str  # SYMMETRIC_MAC or ASYMMETRIC_SIGNATURE

    def sign(self, payload: bytes, key_id: str) -> bytes:
        ...

    def verify(self, payload: bytes, signature: bytes, key: bytes, key_id: str) -> bool:
        ...


class HmacSha256Provider:
    """Built-in symmetric MAC provider (shared key; NOT a digital signature)."""

    scheme = "HMAC-SHA256"
    kind = "SYMMETRIC_MAC"

    def __init__(self, keys: dict[str, bytes]):
        if not isinstance(keys, dict) or not keys:
            raise ValueError("HmacSha256Provider requires a non-empty key map")
        clean: dict[str, bytes] = {}
        for key_id, key in keys.items():
            if not isinstance(key_id, str) or not key_id:
                raise ValueError("key_id must be a non-empty string")
            if not isinstance(key, (bytes, bytearray)) or not key:
                raise ValueError("key material must be non-empty bytes")
            clean[key_id] = bytes(key)
        self._keys = clean

    def sign(self, payload: bytes, key_id: str) -> bytes:
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        if key_id not in self._keys:
            raise ValueError("unknown key_id")
        return hmac.new(self._keys[key_id], bytes(payload), hashlib.sha256).digest()

    def verify(self, payload: bytes, signature: bytes, key: bytes, key_id: str) -> bool:
        if not isinstance(payload, (bytes, bytearray)):
            return False
        if not isinstance(signature, (bytes, bytearray)):
            return False
        if not isinstance(key, (bytes, bytearray)) or not key:
            return False
        expected = hmac.new(bytes(key), bytes(payload), hashlib.sha256).digest()
        return hmac.compare_digest(expected, bytes(signature))


_REGISTERED: dict[str, SignatureProvider] = {}


def register_provider(provider: SignatureProvider) -> None:
    """Register a runtime provider for its declared scheme name."""
    if not isinstance(provider, SignatureProvider):
        raise TypeError("provider must implement scheme, kind, sign and verify")
    if provider.kind not in ("SYMMETRIC_MAC", "ASYMMETRIC_SIGNATURE"):
        raise ValueError("provider kind must be SYMMETRIC_MAC or ASYMMETRIC_SIGNATURE")
    _REGISTERED[provider.scheme] = provider


def get_registered_provider(scheme: str) -> SignatureProvider | None:
    return _REGISTERED.get(scheme)


def clear_registered_providers() -> None:
    """Remove runtime-registered providers (built-ins are unaffected)."""
    _REGISTERED.clear()
