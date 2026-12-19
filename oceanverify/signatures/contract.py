"""OVE-17 signature envelope contracts (V1.2.5) — public interface only.

No private key, secret or real credential is stored in this repository. The
envelope format is generic; concrete signing keys are supplied at runtime by
the caller or a private environment.

HMAC-SHA256 is a symmetric MAC (shared key), NOT a public-key digital
signature. The scheme_kind field makes that distinction explicit and the
validator rejects an envelope that tries to label HMAC as asymmetric.
"""
from __future__ import annotations

import base64
import binascii
import re

ENVELOPE_VERSION = "1.0"
POLICY_VERSION = "1.0"

SIGNING_BODY_FIELDS = (
    "envelope_version",
    "scheme",
    "scheme_kind",
    "signer_identity",
    "key_id",
    "payload_type",
    "payload_digest",
)
ENVELOPE_FIELDS = SIGNING_BODY_FIELDS + ("signature",)

SCHEME_KINDS = {"SYMMETRIC_MAC", "ASYMMETRIC_SIGNATURE"}
BUILTIN_SCHEMES = {"HMAC-SHA256": "SYMMETRIC_MAC"}

SCHEME_RE = re.compile(r"^[A-Z][A-Z0-9-]{1,31}$")
IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
PAYLOAD_TYPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+/_-]{0,63}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class SignatureContractError(ValueError):
    """Raised when an envelope or trust policy violates the signature contract."""


def validate_envelope(envelope: dict) -> None:
    """Validate envelope structure and scheme/kind consistency."""
    if not isinstance(envelope, dict):
        raise SignatureContractError("signature envelope must be an object")
    missing = [k for k in ENVELOPE_FIELDS if k not in envelope]
    if missing:
        raise SignatureContractError("envelope missing fields: " + ", ".join(missing))
    extra = sorted(set(envelope) - set(ENVELOPE_FIELDS))
    if extra:
        raise SignatureContractError("envelope has unsupported fields: " + ", ".join(extra))
    if envelope["envelope_version"] != ENVELOPE_VERSION:
        raise SignatureContractError("unsupported envelope_version")
    scheme = envelope["scheme"]
    if not isinstance(scheme, str) or not SCHEME_RE.match(scheme):
        raise SignatureContractError("invalid scheme name")
    kind = envelope["scheme_kind"]
    if kind not in SCHEME_KINDS:
        raise SignatureContractError("scheme_kind must be SYMMETRIC_MAC or ASYMMETRIC_SIGNATURE")
    if scheme in BUILTIN_SCHEMES and BUILTIN_SCHEMES[scheme] != kind:
        raise SignatureContractError(
            "scheme " + scheme + " is " + BUILTIN_SCHEMES[scheme]
            + " and cannot be labelled " + str(kind)
        )
    identity = envelope["signer_identity"]
    if not isinstance(identity, str) or not IDENTITY_RE.match(identity):
        raise SignatureContractError("invalid signer_identity")
    key_id = envelope["key_id"]
    if not isinstance(key_id, str) or not KEY_ID_RE.match(key_id):
        raise SignatureContractError("invalid key_id")
    payload_type = envelope["payload_type"]
    if not isinstance(payload_type, str) or not PAYLOAD_TYPE_RE.match(payload_type):
        raise SignatureContractError("invalid payload_type")
    digest = envelope["payload_digest"]
    if not isinstance(digest, str) or not HEX64.match(digest):
        raise SignatureContractError("payload_digest must be 64 lowercase hex characters")
    signature = envelope["signature"]
    if not isinstance(signature, str) or not signature:
        raise SignatureContractError("signature must be a non-empty base64 string")
    try:
        raw = base64.b64decode(signature.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise SignatureContractError("signature is not valid base64") from exc
    if not raw:
        raise SignatureContractError("signature decodes to empty bytes")


def validate_trust_policy(policy: dict) -> None:
    """Validate a trust policy: allowed schemes, trusted identities, revocations."""
    if not isinstance(policy, dict):
        raise SignatureContractError("trust policy must be an object")
    if policy.get("policy_version") != POLICY_VERSION:
        raise SignatureContractError("trust policy requires policy_version " + POLICY_VERSION)
    allowed_keys = {
        "policy_version",
        "allowed_schemes",
        "trusted_identities",
        "revoked_identities",
        "revoked_key_ids",
        "require_asymmetric",
    }
    extra = sorted(set(policy) - allowed_keys)
    if extra:
        raise SignatureContractError("trust policy has unsupported keys: " + ", ".join(extra))
    schemes = policy.get("allowed_schemes")
    if not isinstance(schemes, list) or not schemes:
        raise SignatureContractError("allowed_schemes must be a non-empty list")
    if any(not isinstance(s, str) or not SCHEME_RE.match(s) for s in schemes):
        raise SignatureContractError("allowed_schemes contains an invalid scheme name")
    identities = policy.get("trusted_identities")
    if not isinstance(identities, dict) or not identities:
        raise SignatureContractError("trusted_identities must be a non-empty object")
    for identity, record in identities.items():
        if not isinstance(identity, str) or not IDENTITY_RE.match(identity):
            raise SignatureContractError("invalid trusted identity key")
        if not isinstance(record, dict):
            raise SignatureContractError("trusted identity record must be an object")
        unknown = sorted(set(record) - {"key_id", "revoked"})
        if unknown:
            raise SignatureContractError(
                "trusted identity record has unsupported keys: " + ", ".join(unknown)
            )
        if "key_id" in record and (
            not isinstance(record["key_id"], str) or not KEY_ID_RE.match(record["key_id"])
        ):
            raise SignatureContractError("trusted identity key_id is invalid")
        if "revoked" in record and not isinstance(record["revoked"], bool):
            raise SignatureContractError("trusted identity revoked must be a boolean")
    for list_key in ("revoked_identities", "revoked_key_ids"):
        items = policy.get(list_key, [])
        if not isinstance(items, list) or any(not isinstance(x, str) or not x for x in items):
            raise SignatureContractError(list_key + " must be a list of non-empty strings")
    if "require_asymmetric" in policy and not isinstance(policy["require_asymmetric"], bool):
        raise SignatureContractError("require_asymmetric must be a boolean")
