"""OVE-17 trust policy resolution (V1.2.5).

A trust policy lists allowed schemes, trusted identities (with optional key id
and revocation flag) and explicit revocation lists. Unknown identities are
treated as revoked/not trusted.
"""
from __future__ import annotations

from .contract import SignatureContractError, validate_trust_policy


class SignatureTrustError(SignatureContractError):
    """Raised when an identity is untrusted or revoked."""


def is_revoked(identity: str, trust_policy: dict) -> bool:
    """Return True unless the identity is trusted, present and not revoked."""
    if not isinstance(trust_policy, dict):
        return True
    if identity in trust_policy.get("revoked_identities", []):
        return True
    record = trust_policy.get("trusted_identities", {}).get(identity)
    if not isinstance(record, dict):
        return True
    if record.get("revoked") is True:
        return True
    key_id = record.get("key_id", "")
    if key_id and key_id in trust_policy.get("revoked_key_ids", []):
        return True
    return False


def resolve_identity(identity: str, trust_policy: dict) -> dict:
    """Resolve an identity to its public trust record or raise SignatureTrustError."""
    validate_trust_policy(trust_policy)
    identities = trust_policy["trusted_identities"]
    if identity not in identities:
        raise SignatureTrustError("identity not trusted: " + str(identity))
    if is_revoked(identity, trust_policy):
        raise SignatureTrustError("identity or key revoked: " + str(identity))
    record = identities[identity]
    return {
        "identity": identity,
        "key_id": record.get("key_id", ""),
        "revoked": False,
    }
