"""OVE-17 digital-signature envelope layer (V1.2.5) — pluggable, zero dependency.

HMAC-SHA256 is the only built-in provider and is explicitly a symmetric MAC.
Asymmetric schemes require a runtime provider; without one verification is
BLOCKED rather than approximated with a hash or MAC.
"""
from .contract import (
    ENVELOPE_FIELDS,
    ENVELOPE_VERSION,
    SignatureContractError,
    validate_envelope,
    validate_trust_policy,
)
from .envelope import create_envelope, payload_digest, serialize_envelope, signing_body
from .providers import (
    HmacSha256Provider,
    SignatureProvider,
    clear_registered_providers,
    get_registered_provider,
    register_provider,
)
from .trust import SignatureTrustError, is_revoked, resolve_identity
from .verifier import verify_payload_digest, verify_signature

__all__ = [
    "ENVELOPE_VERSION",
    "ENVELOPE_FIELDS",
    "SignatureContractError",
    "SignatureTrustError",
    "SignatureProvider",
    "HmacSha256Provider",
    "validate_envelope",
    "validate_trust_policy",
    "register_provider",
    "get_registered_provider",
    "clear_registered_providers",
    "payload_digest",
    "signing_body",
    "create_envelope",
    "serialize_envelope",
    "is_revoked",
    "resolve_identity",
    "verify_payload_digest",
    "verify_signature",
]
