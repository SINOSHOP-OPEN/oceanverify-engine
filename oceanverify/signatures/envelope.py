"""OVE-17 envelope construction and serialisation (V1.2.5).

The signature is computed over the canonical JSON bytes of the envelope's
signing body (all fields except ``signature``), which binds scheme, kind,
signer identity, key id, payload type and payload digest together.
"""
from __future__ import annotations

import base64
import hashlib

from ..replay.canonicalize import canonicalize
from .contract import (
    ENVELOPE_VERSION,
    IDENTITY_RE,
    KEY_ID_RE,
    PAYLOAD_TYPE_RE,
    SignatureContractError,
    validate_envelope,
)


def payload_digest(payload: bytes) -> str:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    return hashlib.sha256(bytes(payload)).hexdigest()


def signing_body(envelope: dict) -> bytes:
    """Canonical bytes over which the envelope signature is computed."""
    from .contract import SIGNING_BODY_FIELDS

    return canonicalize({k: envelope[k] for k in SIGNING_BODY_FIELDS})


def create_envelope(payload: bytes, payload_type: str, identity: str, *,
                    provider, key_id: str = "default") -> dict:
    """Create a signed envelope around ``payload`` using the given provider.

    ``provider`` must implement the SignatureProvider protocol (scheme, kind,
    sign). The envelope's scheme_kind equals the provider's kind, so a
    symmetric MAC is always labelled SYMMETRIC_MAC.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    if not isinstance(payload_type, str) or not PAYLOAD_TYPE_RE.match(payload_type):
        raise SignatureContractError("invalid payload_type")
    if not isinstance(identity, str) or not IDENTITY_RE.match(identity):
        raise SignatureContractError("invalid signer identity")
    if not isinstance(key_id, str) or not KEY_ID_RE.match(key_id):
        raise SignatureContractError("invalid key_id")
    scheme = getattr(provider, "scheme", None)
    kind = getattr(provider, "kind", None)
    sign = getattr(provider, "sign", None)
    if not isinstance(scheme, str) or not isinstance(kind, str) or not callable(sign):
        raise SignatureContractError("provider does not implement the signature protocol")
    envelope = {
        "envelope_version": ENVELOPE_VERSION,
        "scheme": scheme,
        "scheme_kind": kind,
        "signer_identity": identity,
        "key_id": key_id,
        "payload_type": payload_type,
        "payload_digest": payload_digest(payload),
        "signature": "",
    }
    raw_signature = sign(signing_body(envelope), key_id)
    if not isinstance(raw_signature, (bytes, bytearray)) or not raw_signature:
        raise SignatureContractError("provider returned no signature bytes")
    envelope["signature"] = base64.b64encode(bytes(raw_signature)).decode("ascii")
    validate_envelope(envelope)
    return envelope


def serialize_envelope(envelope: dict) -> bytes:
    """Validate and serialise an envelope to canonical UTF-8 JSON bytes."""
    validate_envelope(envelope)
    return canonicalize(envelope)
