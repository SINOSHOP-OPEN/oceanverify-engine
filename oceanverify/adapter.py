"""Adapter contract (V1.2.3) — public interface only.

This module defines the *shape* of an engineering-model adapter. It contains
NO project implementation, NO physical equations, NO material/geometry values,
NO control law and NO calibration constants. Concrete project models (including
BEIDOU7/SINOSFT/SINOTIDE/SINOPORT internal models) stay in private environments
and are never imported by the public engine.

The engine receives only审核后的摘要 (identifier, version, requirements, test
results, evidence digests, SHA-256, and public conclusions) through these
methods — never the protected model internals.
"""
from __future__ import annotations
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class VerificationAdapter(Protocol):
    """Seven-method public contract. Implement in a private environment.

    Every method is a boundary check or a reproducible summary; none exposes
    the underlying model's parameters or control logic to the public engine.
    """

    def validate_inputs(self, inputs: dict) -> list[str]:
        """Return a list of input-integrity errors (empty = valid)."""
        ...

    def model_identity(self) -> dict:
        """Return public identity: model_id, version, source digest. No internals."""
        ...

    def execute(self, inputs: dict) -> dict:
        """Run the private model; return public outputs only (no raw internals)."""
        ...

    def validate_outputs(self, outputs: dict) -> list[str]:
        """Return output-integrity errors; judge bounds, not parameters."""
        ...

    def export_evidence(self, outputs: dict) -> dict:
        """Return evidence descriptors: path, sha256, size_bytes, media_type."""
        ...

    def reproduce(self, inputs: dict, outputs: dict) -> dict:
        """Independently recompute a digest proving the result is reproducible."""
        ...

    def get_scope(self) -> dict:
        """Declare applicability: e_level, p_level, stated limits, conditions."""
        ...


# Public-engine input whitelist: the ONLY adapter fields the engine may consume.
# Anything else (equations, parameters, control logic) is out of scope by design.
PUBLIC_INPUT_FIELDS = (
    "model_id", "model_version", "source_commit",
    "verification_requirements", "test_results",
    "evidence_digests", "sha256", "public_conclusion",
)

# OVE-09: per-field schemas. Each allowed field has an explicit type contract.
# Nested structures declare their own allowed keys; unknown keys are dropped,
# never passed through. No project-specific value is encoded here.
FIELD_SCHEMA = {
    "model_id": str, "model_version": str, "source_commit": str,
    "sha256": str, "public_conclusion": str,
    "verification_requirements": list,   # list[str] requirement IDs
    "test_results": dict,                # only TEST_RESULT_KEYS survive
    "evidence_digests": list,            # list[dict] with EVIDENCE_KEYS
}
TEST_RESULT_KEYS = ("total", "passed", "failed", "blocked", "outcome")
EVIDENCE_KEYS = ("evidence_id", "sha256", "size_bytes", "media_type")

# Generic sensitive-content forms (NOT project values): a string carrying a
# numeric value with an engineering unit, or an explicit assignment of a
# protected parameter, is flagged regardless of the specific number.
_SENSITIVE_FORMS = (
    r"\b[0-9]+(?:\.[0-9]+)?\s*(?:MPa|kPa|kN|MW|m/s|kg/m|N|J|W)\b",
    r"配比\s*[:：=]", r"控制律\s*[:：=]", r"标定值\s*[:：=]",
)


def _type_ok(value, expected) -> bool:
    if expected is str:
        return isinstance(value, str)
    if expected is list:
        return isinstance(value, list)
    if expected is dict:
        return isinstance(value, dict)
    return False


def _sensitive(value) -> bool:
    """Separate content check: flag generic risk forms in any scalar string."""
    import re
    if isinstance(value, str):
        return any(re.search(p, value, re.I) for p in _SENSITIVE_FORMS)
    return False


def _filter_value(key, value):
    """Recursively reduce a field to its declared shape; drop unknown keys."""
    import re
    if key == "verification_requirements":
        return [v for v in value if isinstance(v, str) and not _sensitive(v)]
    if key == "test_results":
        out = {}
        for k in TEST_RESULT_KEYS:
            if k in value and not _sensitive(value[k]):
                out[k] = value[k]
        return out
    if key == "evidence_digests":
        out = []
        for item in value:
            if not isinstance(item, dict):
                continue
            reduced = {}
            for k in EVIDENCE_KEYS:
                if k in item and not _sensitive(item[k]):
                    reduced[k] = item[k]
            if reduced:
                out.append(reduced)
        return out
    # scalar string fields
    return value


def public_payload(adapter_output: dict, *, strict: bool = True) -> dict:
    """OVE-09: recursively project an adapter result onto the public whitelist.

    - top-level unknown fields are dropped (never passed through)
    - each allowed field must match its declared type (type check)
    - nested dict/list fields are reduced to declared sub-keys (recursive)
    - generic sensitive CONTENT forms are removed independently of keys
    - ``strict=True``: a field failing its type check is omitted, not guessed
    """
    out = {}
    for k in PUBLIC_INPUT_FIELDS:
        if k not in adapter_output:
            continue
        v = adapter_output[k]
        if not _type_ok(v, FIELD_SCHEMA[k]):
            if strict:
                continue
            out[k] = None
            continue
        if _sensitive(v) and isinstance(v, str):
            continue  # scalar content risk -> drop field
        out[k] = _filter_value(k, v)
    return out
