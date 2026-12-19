"""Deterministic canonical serialisation and SHA-256 digest helpers.

Generic JSON values only. No project data, no physical parameter, no model
internals are embedded or inferred here.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


def canonicalize(value: Any) -> bytes:
    """Return canonical UTF-8 JSON bytes (sorted keys, compact separators).

    Rejects NaN/Infinity and non-JSON-serialisable objects so that two
    semantically identical payloads always produce identical bytes.
    """
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "value is not canonical-JSON serialisable: " + exc.__class__.__name__
        ) from exc
    return text.encode("utf-8")


def calculate_digest(data: bytes) -> str:
    """SHA-256 hex digest of raw bytes (integrity only, not a signature)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("calculate_digest requires bytes")
    return hashlib.sha256(bytes(data)).hexdigest()
