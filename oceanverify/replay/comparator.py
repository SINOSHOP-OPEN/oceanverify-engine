"""OVE-13 output comparator (V1.2.5).

Comparison results are MATCH, MISMATCH or NOT_COMPARABLE. There is no PASS:
a match only states that the declared public outputs are reproducible under the
declared comparison policy; it is not a physical or engineering verdict.
"""
from __future__ import annotations

from typing import Any

from .canonicalize import calculate_digest, canonicalize
from .contract import validate_comparison_policy


def _digest_or_empty(value: Any) -> str:
    try:
        return calculate_digest(canonicalize(value))
    except ValueError:
        return ""


def _result(comparison: str, mode: str, fields: list[str],
            original_digest: str, replayed_digest: str,
            differing_keys: list[str], reason: str) -> dict:
    return {
        "comparison": comparison,
        "mode": mode,
        "fields": fields,
        "original_digest": original_digest,
        "replayed_digest": replayed_digest,
        "differing_keys": differing_keys,
        "reason": reason,
    }


def compare_exact(original: dict, replayed: dict) -> dict:
    """Compare two outputs by exact canonical JSON equality.

    Non-object outputs (lists, scalars, None) are NOT_COMPARABLE: the replay
    contract only defines comparison semantics for JSON objects.
    """
    if not isinstance(original, dict) or not isinstance(replayed, dict):
        return _result(
            "NOT_COMPARABLE", "EXACT", [],
            _digest_or_empty(original), _digest_or_empty(replayed),
            [], "OUTPUTS_NOT_OBJECTS",
        )
    original_digest = _digest_or_empty(original)
    replayed_digest = _digest_or_empty(replayed)
    if not original_digest or not replayed_digest:
        return _result(
            "NOT_COMPARABLE", "EXACT", [], original_digest, replayed_digest,
            [], "OUTPUTS_NOT_CANONICAL",
        )
    if original_digest == replayed_digest:
        return _result("MATCH", "EXACT", [], original_digest, replayed_digest, [], "OK")
    keys = sorted(set(original) | set(replayed))
    differing = [
        key for key in keys
        if _digest_or_empty(original.get(key)) != _digest_or_empty(replayed.get(key))
        or (key in original) != (key in replayed)
    ]
    return _result(
        "MISMATCH", "EXACT", [], original_digest, replayed_digest,
        differing, "CANONICAL_DIGEST_DIFFERS",
    )


def compare_with_policy(original: dict, replayed: dict, policy: dict) -> dict:
    """Compare under a validated policy (EXACT or SELECTED_FIELDS).

    Raises ReplayContractError when the policy itself is invalid. Missing
    selected fields yield NOT_COMPARABLE rather than a partial match.
    """
    validate_comparison_policy(policy)
    mode = policy["mode"]
    if mode == "EXACT":
        return compare_exact(original, replayed)

    fields = list(policy["fields"])
    if not isinstance(original, dict) or not isinstance(replayed, dict):
        return _result(
            "NOT_COMPARABLE", mode, fields,
            _digest_or_empty(original), _digest_or_empty(replayed),
            [], "OUTPUTS_NOT_OBJECTS",
        )
    missing = [f for f in fields if f not in original or f not in replayed]
    if missing:
        return _result(
            "NOT_COMPARABLE", mode, fields,
            _digest_or_empty({f: original[f] for f in fields if f in original}),
            _digest_or_empty({f: replayed[f] for f in fields if f in replayed}),
            missing, "MISSING_DECLARED_FIELDS",
        )
    subset_original = {f: original[f] for f in fields}
    subset_replayed = {f: replayed[f] for f in fields}
    original_digest = _digest_or_empty(subset_original)
    replayed_digest = _digest_or_empty(subset_replayed)
    if not original_digest or not replayed_digest:
        return _result(
            "NOT_COMPARABLE", mode, fields, original_digest, replayed_digest,
            [], "OUTPUTS_NOT_CANONICAL",
        )
    if original_digest == replayed_digest:
        return _result("MATCH", mode, fields, original_digest, replayed_digest, [], "OK")
    differing = [
        f for f in fields
        if _digest_or_empty(subset_original[f]) != _digest_or_empty(subset_replayed[f])
    ]
    return _result(
        "MISMATCH", mode, fields, original_digest, replayed_digest,
        differing, "DECLARED_FIELD_DIGEST_DIFFERS",
    )
