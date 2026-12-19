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


def public_payload(adapter_output: dict) -> dict:
    """Project an adapter result onto the public whitelist.

    Drops any key not in PUBLIC_INPUT_FIELDS so protected internals cannot leak
    into the public record even if a private adapter over-shares.
    """
    return {k: adapter_output[k] for k in PUBLIC_INPUT_FIELDS if k in adapter_output}
