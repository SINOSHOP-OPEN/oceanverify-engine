"""OVE-17 envelope verification (V1.2.5).

Verification result statuses:
- VALID    signature matches and (if supplied) trust checks pass
- INVALID  malformed envelope, payload digest mismatch or signature mismatch
- REJECTED trust policy denies the identity, key or scheme
- BLOCKED  verification key missing or no provider for the declared scheme

A VALID result covers envelope integrity and signer-key possession only. For a
SYMMETRIC_MAC scheme it is shared-key authentication, not a public-key digital
signature; ``is_digital_signature`` is False in that case. A valid result never
asserts engineering correctness.
"""
from __future__ import annotations

import base64
import hashlib
import hmac

from .contract import (
    SignatureContractError,
    validate_envelope,
    validate_trust_policy,
)
from .envelope import signing_body
from .providers import get_registered_provider
from .trust import is_revoked


def _base_result() -> dict:
    return {
        "status": "INVALID",
        "valid": False,
        "reason": "",
        "scheme": "",
        "scheme_kind": "",
        "is_digital_signature": False,
        "signer_identity": "",
        "verification_class": "NOT_VERIFIED",
        "trust_policy_version": None,
    }


def verify_payload_digest(envelope: dict, payload: bytes) -> bool:
    """Constant-time comparison of payload SHA-256 against the envelope digest."""
    if not isinstance(envelope, dict) or not isinstance(payload, (bytes, bytearray)):
        return False
    declared = envelope.get("payload_digest")
    if not isinstance(declared, str):
        return False
    actual = hashlib.sha256(bytes(payload)).hexdigest()
    return hmac.compare_digest(declared, actual)


def verify_signature(envelope: dict, public_key: bytes, *,
                     payload: bytes | None = None,
                     trust_policy: dict | None = None,
                     provider=None) -> dict:
    """Verify an envelope; return a structured result dict (never raises on bad input).

    For SYMMETRIC_MAC schemes, ``public_key`` is the shared verification key.
    """
    result = _base_result()
    try:
        validate_envelope(envelope)
    except SignatureContractError as exc:
        result["reason"] = "MALFORMED_ENVELOPE:" + str(exc)
        return result
    result["scheme"] = envelope["scheme"]
    result["scheme_kind"] = envelope["scheme_kind"]
    result["signer_identity"] = envelope["signer_identity"]
    result["is_digital_signature"] = envelope["scheme_kind"] == "ASYMMETRIC_SIGNATURE"

    if trust_policy is not None:
        result["trust_policy_version"] = (
            trust_policy.get("policy_version") if isinstance(trust_policy, dict) else None
        )

    if payload is not None:
        if not verify_payload_digest(envelope, payload):
            result["reason"] = "PAYLOAD_DIGEST_MISMATCH"
            return result

    if trust_policy is not None:
        try:
            validate_trust_policy(trust_policy)
        except SignatureContractError:
            result["status"] = "REJECTED"
            result["reason"] = "TRUST_POLICY_INVALID"
            return result
        identity = envelope["signer_identity"]
        if identity not in trust_policy["trusted_identities"]:
            result["status"] = "REJECTED"
            result["reason"] = "UNTRUSTED_IDENTITY"
            return result
        if is_revoked(identity, trust_policy):
            result["status"] = "REJECTED"
            result["reason"] = "REVOKED_KEY"
            return result
        if envelope["scheme"] not in trust_policy["allowed_schemes"]:
            result["status"] = "REJECTED"
            result["reason"] = "SCHEME_NOT_ALLOWED"
            return result
        if trust_policy.get("require_asymmetric") and envelope["scheme_kind"] != "ASYMMETRIC_SIGNATURE":
            result["status"] = "REJECTED"
            result["reason"] = "ASYMMETRIC_REQUIRED"
            return result
        expected_key_id = trust_policy["trusted_identities"][identity].get("key_id", "")
        if expected_key_id and expected_key_id != envelope["key_id"]:
            result["status"] = "REJECTED"
            result["reason"] = "KEY_ID_MISMATCH"
            return result

    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        result["status"] = "BLOCKED"
        result["reason"] = "VERIFICATION_KEY_MISSING"
        return result
    try:
        raw_signature = base64.b64decode(envelope["signature"].encode("ascii"), validate=True)
    except Exception:
        result["reason"] = "MALFORMED_SIGNATURE_ENCODING"
        return result
    body = signing_body(envelope)
    scheme = envelope["scheme"]
    kind = envelope["scheme_kind"]

    if scheme == "HMAC-SHA256":
        if kind != "SYMMETRIC_MAC":  # defensive; validator already enforces this
            result["reason"] = "SCHEME_KIND_MISMATCH"
            return result
        expected = hmac.new(bytes(public_key), body, hashlib.sha256).digest()
        ok = hmac.compare_digest(expected, raw_signature)
    else:
        active = provider if provider is not None else get_registered_provider(scheme)
        if active is None:
            result["status"] = "BLOCKED"
            result["reason"] = "PROVIDER_UNAVAILABLE"
            return result
        if getattr(active, "scheme", None) != scheme or getattr(active, "kind", None) != kind:
            result["status"] = "BLOCKED"
            result["reason"] = "PROVIDER_SCHEME_MISMATCH"
            return result
        try:
            ok = bool(active.verify(body, raw_signature, bytes(public_key), envelope["key_id"]))
        except Exception:
            result["status"] = "BLOCKED"
            result["reason"] = "PROVIDER_ERROR"
            return result

    if ok:
        result["status"] = "VALID"
        result["valid"] = True
        result["reason"] = "OK"
        # HMAC is shared-key authentication only; SIGNATURE_VERIFIED is
        # reserved for a scheme whose declared kind is ASYMMETRIC_SIGNATURE.
        result["verification_class"] = (
            "MAC_VERIFIED" if kind == "SYMMETRIC_MAC" else "SIGNATURE_VERIFIED"
        )
    else:
        result["status"] = "INVALID"
        result["reason"] = "SIGNATURE_MISMATCH"
    return result
