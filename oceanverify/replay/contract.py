"""OVE-13 replay contracts (V1.2.5) — public interface only.

A replay package carries only public, already-published inputs and expected
outputs together with their SHA-256 digests. Private model internals, keys,
credentials and implementation parameters are rejected by structural scan;
they must never enter a public replay record.

Validation functions return None on success and raise ReplayContractError on
any violation.
"""
from __future__ import annotations

import re
from typing import Any

from .canonicalize import calculate_digest, canonicalize

HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE_TEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")

PACKAGE_SCHEMA_VERSION = "1.0"
POLICY_SCHEMA_VERSION = "1.0"

REPLAY_STATUSES = {"COMPLETED", "BLOCKED"}
COMPARISON_RESULTS = {"MATCH", "MISMATCH", "NOT_COMPARABLE"}
COMPARISON_MODES = {"EXACT", "SELECTED_FIELDS"}

PACKAGE_REQUIRED = (
    "schema_version",
    "package_id",
    "project_id",
    "source_commit",
    "engine_version",
    "inputs",
    "input_digest",
    "expected_outputs",
    "expected_output_digest",
    "verification_scope",
)

RESULT_REQUIRED = (
    "replay_status",
    "input_digest",
    "output_digest",
    "outputs",
    "environment",
    "adapter_invoked",
    "reason",
)

RECORD_REQUIRED = (
    "record_type",
    "schema_version",
    "package_id",
    "project_id",
    "source_commit",
    "input_digest",
    "expected_output_digest",
    "replay_status",
    "output_digest",
    "comparison",
    "comparison_mode",
    "environment",
    "verification_scope",
    "review_status",
    "signature_status",
    "limitations",
)

# Field names that must never appear in a public package, replay result or
# public report. Keys are matched case-insensitively; any underscore-prefixed
# key is treated as private by convention.
PRIVATE_FIELD_NAMES = {
    "private",
    "internals",
    "model_params",
    "model_internals",
    "control_law",
    "control_params",
    "calibration",
    "calibration_values",
    "private_key",
    "secret",
    "secrets",
    "credentials",
    "api_key",
    "password",
    "token",
}
PRIVATE_PREFIXES = ("private_", "internal_", "secret_", "_")


class ReplayContractError(ValueError):
    """Raised when a replay package, result, policy or record violates contract."""


def is_private_field(name: Any) -> bool:
    if not isinstance(name, str):
        return True
    low = name.strip().lower()
    if low in PRIVATE_FIELD_NAMES:
        return True
    return any(low.startswith(prefix) for prefix in PRIVATE_PREFIXES)


def find_private_fields(value: Any, path: str = "$") -> list[str]:
    """Recursively locate private-looking field names in a JSON-like value."""
    hits: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if is_private_field(key):
                hits.append(path + "." + str(key))
            hits.extend(find_private_fields(item, path + "." + str(key)))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            hits.extend(find_private_fields(item, path + "[" + str(index) + "]"))
    return hits


def _require_text(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ReplayContractError(field + " must be a non-empty string")


def _require_safe_id(value: Any, field: str) -> None:
    if not isinstance(value, str) or not SAFE_TEXT.match(value):
        raise ReplayContractError(field + " must match " + SAFE_TEXT.pattern)


def _require_digest(value: Any, field: str) -> None:
    if not isinstance(value, str) or not HEX64.match(value):
        raise ReplayContractError(field + " must be a lowercase 64-hex SHA-256 digest")


def _reject_private(value: Any, label: str) -> None:
    hits = find_private_fields(value)
    if hits:
        raise ReplayContractError(
            label + " contains private fields: " + ", ".join(hits[:5])
        )


def _digest_of(value: Any, field: str) -> str:
    try:
        return calculate_digest(canonicalize(value))
    except ValueError as exc:
        raise ReplayContractError(field + " is not canonical JSON") from exc


def validate_replay_package(package: dict) -> None:
    """Validate a public replay package; raise ReplayContractError if invalid.

    Enforces that declared input and expected-output digests match the actual
    canonical bytes, so a modified input is rejected before any adapter runs.
    """
    if not isinstance(package, dict):
        raise ReplayContractError("replay package must be an object")
    _reject_private(package, "replay package")
    missing = [k for k in PACKAGE_REQUIRED if k not in package]
    if missing:
        raise ReplayContractError("replay package missing keys: " + ", ".join(missing))
    extra = sorted(set(package) - set(PACKAGE_REQUIRED))
    if extra:
        raise ReplayContractError("replay package has unsupported keys: " + ", ".join(extra))
    if package["schema_version"] != PACKAGE_SCHEMA_VERSION:
        raise ReplayContractError("unsupported replay package schema_version")
    _require_safe_id(package["package_id"], "package_id")
    _require_safe_id(package["project_id"], "project_id")
    _require_safe_id(package["source_commit"], "source_commit")
    _require_text(package["engine_version"], "engine_version")
    _require_text(package["verification_scope"], "verification_scope")
    if not isinstance(package["inputs"], dict):
        raise ReplayContractError("inputs must be an object")
    if not isinstance(package["expected_outputs"], dict):
        raise ReplayContractError("expected_outputs must be an object")
    _require_digest(package["input_digest"], "input_digest")
    _require_digest(package["expected_output_digest"], "expected_output_digest")
    if _digest_of(package["inputs"], "inputs") != package["input_digest"]:
        raise ReplayContractError("input_digest does not match canonical inputs")
    if _digest_of(package["expected_outputs"], "expected_outputs") != package["expected_output_digest"]:
        raise ReplayContractError("expected_output_digest does not match canonical expected_outputs")


def validate_replay_result(result: dict) -> None:
    """Validate a replay execution result; raise ReplayContractError if invalid."""
    if not isinstance(result, dict):
        raise ReplayContractError("replay result must be an object")
    missing = [k for k in RESULT_REQUIRED if k not in result]
    if missing:
        raise ReplayContractError("replay result missing keys: " + ", ".join(missing))
    if result["replay_status"] not in REPLAY_STATUSES:
        raise ReplayContractError("replay_status must be COMPLETED or BLOCKED")
    if not isinstance(result["adapter_invoked"], bool):
        raise ReplayContractError("adapter_invoked must be a boolean")
    _require_text(result["input_digest"], "input_digest")
    if not HEX64.match(result["input_digest"]):
        raise ReplayContractError("result input_digest must be 64-hex")
    if not isinstance(result["outputs"], dict):
        raise ReplayContractError("outputs must be an object")
    if not isinstance(result["environment"], dict):
        raise ReplayContractError("environment must be an object")
    _require_text(result["reason"], "reason")
    _reject_private(result["outputs"], "replay outputs")
    if result["replay_status"] == "COMPLETED":
        if result["adapter_invoked"] is not True:
            raise ReplayContractError("COMPLETED replay requires adapter_invoked=True")
        if not HEX64.match(str(result["output_digest"])):
            raise ReplayContractError("COMPLETED replay requires a 64-hex output_digest")
        if _digest_of(result["outputs"], "outputs") != result["output_digest"]:
            raise ReplayContractError("output_digest does not match canonical outputs")
        for key in ("runtime", "platform"):
            if not isinstance(result["environment"].get(key), str) or not result["environment"][key]:
                raise ReplayContractError("COMPLETED replay requires environment." + key)
    else:
        if result["output_digest"] != "":
            raise ReplayContractError("BLOCKED replay must not carry an output_digest")
        if result["outputs"]:
            raise ReplayContractError("BLOCKED replay must not carry outputs")


def validate_comparison_policy(policy: dict) -> None:
    """Validate an exact/selected-field comparison policy.

    Approximate or tolerance-based comparison is deliberately not supported by
    this contract: any tolerance key or unknown mode is rejected.
    """
    if not isinstance(policy, dict):
        raise ReplayContractError("comparison policy must be an object")
    _reject_private(policy, "comparison policy")
    if policy.get("policy_version") != POLICY_SCHEMA_VERSION:
        raise ReplayContractError("comparison policy requires policy_version " + POLICY_SCHEMA_VERSION)
    allowed_keys = {"policy_version", "mode", "fields"}
    extra = sorted(set(policy) - allowed_keys)
    if extra:
        raise ReplayContractError(
            "comparison policy has unsupported keys: " + ", ".join(extra)
        )
    mode = policy.get("mode")
    if mode not in COMPARISON_MODES:
        raise ReplayContractError(
            "comparison mode must be one of " + ", ".join(sorted(COMPARISON_MODES))
        )
    fields = policy.get("fields", [])
    if not isinstance(fields, list) or any(not isinstance(f, str) or not f.strip() for f in fields):
        raise ReplayContractError("fields must be a list of non-empty strings")
    if len(set(fields)) != len(fields):
        raise ReplayContractError("fields must not contain duplicates")
    for field in fields:
        if is_private_field(field):
            raise ReplayContractError("fields must not name private fields: " + field)
    if mode == "SELECTED_FIELDS" and not fields:
        raise ReplayContractError("SELECTED_FIELDS mode requires at least one field")
    if mode == "EXACT" and fields:
        raise ReplayContractError("EXACT mode does not accept fields")


__all__ = [
    "ReplayContractError",
    "PACKAGE_SCHEMA_VERSION",
    "POLICY_SCHEMA_VERSION",
    "REPLAY_STATUSES",
    "COMPARISON_RESULTS",
    "COMPARISON_MODES",
    "PACKAGE_REQUIRED",
    "RESULT_REQUIRED",
    "RECORD_REQUIRED",
    "is_private_field",
    "find_private_fields",
    "validate_replay_package",
    "validate_replay_result",
    "validate_comparison_policy",
]
