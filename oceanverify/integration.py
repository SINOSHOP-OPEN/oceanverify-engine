"""V1.2.7 cross-module integration: signed replay evidence bundle.

Binds an OVE-13 public replay record to an OVE-17 signature envelope. The
bundle records that the replay record bytes were signed and verifies the
signature before exposing any trusted evidence state. A replay MATCH never
becomes an engineering PASS, and a failed signature verification withholds
the trusted-evidence display instead of showing a valid evidence state.
"""
from __future__ import annotations

from .replay.canonicalize import calculate_digest, canonicalize
from .replay.contract import ReplayContractError, find_private_fields
from .replay.report import validate_replay_record
from .signatures import create_envelope, verify_signature
from .signatures.contract import SignatureContractError, validate_envelope

BUNDLE_FIELDS = (
    "bundle_type",
    "schema_version",
    "replay_record",
    "replay_record_digest",
    "signature_envelope",
    "review_status",
)
LIMITATIONS = (
    "The signature proves integrity of the signed replay record bytes and possession of the "
    "signing key only; it does not validate the replay result or the underlying engineering claim.",
    "A replay MATCH is a reproducibility comparison and never an engineering PASS.",
    "Review status starts at NOT_REVIEWED; a separate independent reviewer record is required.",
)


class IntegrationError(ValueError):
    """Raised when a signed replay bundle violates its integration contract."""


def summarize_replay_outcome(record: dict) -> str:
    """Return the replay comparison outcome label; never returns PASS."""
    validate_replay_record(record)
    if record["replay_status"] == "BLOCKED":
        return "REPLAY_BLOCKED"
    return {
        "MATCH": "REPLAY_MATCH",
        "MISMATCH": "REPLAY_MISMATCH",
        "NOT_COMPARABLE": "NOT_COMPARABLE",
    }[record["comparison"]]


def sign_replay_record(record: dict, *, provider, identity: str,
                       key_id: str = "default") -> dict:
    """Create a signed replay evidence bundle from a validated replay record."""
    try:
        validate_replay_record(record)
    except ReplayContractError as exc:
        raise IntegrationError("invalid replay record: " + str(exc)) from exc
    payload = canonicalize(record)
    envelope = create_envelope(payload, "application/json", identity,
                               provider=provider, key_id=key_id)
    bundle = {
        "bundle_type": "SIGNED_REPLAY_RECORD",
        "schema_version": "1.0",
        "replay_record": record,
        "replay_record_digest": calculate_digest(payload),
        "signature_envelope": envelope,
        "review_status": "NOT_REVIEWED",
    }
    validate_signed_replay_bundle(bundle)
    return bundle


def validate_signed_replay_bundle(bundle: dict) -> None:
    if not isinstance(bundle, dict):
        raise IntegrationError("signed replay bundle must be an object")
    if find_private_fields(bundle):
        raise IntegrationError("signed replay bundle contains private fields")
    missing = [k for k in BUNDLE_FIELDS if k not in bundle]
    if missing:
        raise IntegrationError("signed replay bundle missing keys: " + ", ".join(missing))
    extra = sorted(set(bundle) - set(BUNDLE_FIELDS))
    if extra:
        raise IntegrationError("signed replay bundle has unsupported keys: " + ", ".join(extra))
    if bundle["bundle_type"] != "SIGNED_REPLAY_RECORD":
        raise IntegrationError("invalid bundle_type")
    if bundle["schema_version"] != "1.0":
        raise IntegrationError("unsupported bundle schema_version")
    if bundle["review_status"] != "NOT_REVIEWED":
        raise IntegrationError("bundle review_status must be NOT_REVIEWED")
    try:
        validate_replay_record(bundle["replay_record"])
    except ReplayContractError as exc:
        raise IntegrationError("invalid replay record: " + str(exc)) from exc
    try:
        validate_envelope(bundle["signature_envelope"])
    except SignatureContractError as exc:
        raise IntegrationError("invalid signature envelope: " + str(exc)) from exc
    digest = bundle["replay_record_digest"]
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise IntegrationError("replay_record_digest must be a 64-hex digest")
    if bundle["signature_envelope"]["payload_digest"] != digest:
        raise IntegrationError("envelope payload_digest does not match replay_record_digest")


def verify_signed_replay_bundle(bundle: dict, public_key: bytes, *,
                                trust_policy: dict | None = None) -> dict:
    """Verify a signed replay bundle; withhold trusted-evidence display on failure."""
    try:
        validate_signed_replay_bundle(bundle)
    except IntegrationError as exc:
        return {
            "bundle_status": "BUNDLE_INVALID",
            "trust_status": "WITHHELD",
            "trust_verification_status": "TRUST_NOT_VERIFIED",
            "verification_class": "NOT_VERIFIED",
            "evidence_trust_display": "NOT_TRUSTED",
            "replay_outcome": "NOT_EVALUATED",
            "replay_match_produces_pass": False,
            "review_status": "NOT_REVIEWED",
            "reason": "BUNDLE_INVALID:" + str(exc),
            "limitations": list(LIMITATIONS),
        }
    record = bundle["replay_record"]
    payload = canonicalize(record)
    replay_outcome = summarize_replay_outcome(record)
    if calculate_digest(payload) != bundle["replay_record_digest"]:
        return {
            "bundle_status": "RECORD_DIGEST_MISMATCH",
            "trust_status": "WITHHELD",
            "trust_verification_status": "TRUST_NOT_VERIFIED",
            "verification_class": "NOT_VERIFIED",
            "evidence_trust_display": "NOT_TRUSTED",
            "replay_outcome": replay_outcome,
            "replay_match_produces_pass": False,
            "review_status": "NOT_REVIEWED",
            "reason": "REPLAY_RECORD_MODIFIED",
            "limitations": list(LIMITATIONS),
        }
    signature_result = verify_signature(
        bundle["signature_envelope"], public_key, payload=payload,
        trust_policy=trust_policy,
    )
    if signature_result["status"] != "VALID":
        return {
            "bundle_status": "SIGNATURE_NOT_VALID",
            "signature_verification": signature_result,
            "trust_status": "WITHHELD",
            "trust_verification_status": "TRUST_NOT_VERIFIED",
            "verification_class": "NOT_VERIFIED",
            "evidence_trust_display": "NOT_TRUSTED",
            "replay_outcome": replay_outcome,
            "replay_match_produces_pass": False,
            "review_status": "NOT_REVIEWED",
            "reason": signature_result["reason"],
            "limitations": list(LIMITATIONS),
        }
    return {
        "bundle_status": "SIGNED_REPLAY_VERIFIED",
        "signature_verification": signature_result,
        "trust_status": "SIGNATURE_VALID",
        "trust_verification_status": "TRUST_VERIFIED",
        "verification_class": signature_result.get("verification_class", "NOT_VERIFIED"),
        "trust_policy_version": signature_result.get("trust_policy_version"),
        "evidence_trust_display": "SOFTWARE_EVIDENCE_ONLY",
        "replay_outcome": replay_outcome,
        "replay_match_produces_pass": False,
        "review_status": "NOT_REVIEWED",
        "reason": "OK",
        "limitations": list(LIMITATIONS),
    }
