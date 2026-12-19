"""OVE-16 multi-model cross-validation contract (V1.2.6).

Only reviewed model identifiers, versions, public input/output digests and
result classifications are compared. Model internals are never accepted or
requested. Model independence is never assumed: shared data sources and shared
assumptions must be declared explicitly.
"""
from __future__ import annotations

import re

from ..replay.contract import find_private_fields

SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
POLICY_MODES = {"DIGEST_EQUALITY", "RESULT_CLASS"}
INDEPENDENCE_STATUSES = {"DECLARED_INDEPENDENT", "SHARED_INPUTS_DISCLOSED", "NOT_DECLARED"}
REQUIRED = (
    "comparison_id",
    "schema_version",
    "model_a_reference",
    "model_b_reference",
    "input_digest",
    "output_digests",
    "comparison_policy",
    "independence_declaration",
    "limitations",
    "review_status",
)
FORBIDDEN_KEYS = {
    "model_internals", "model_parameters", "model_params", "equations", "algorithm",
    "solver", "calibration", "control_law", "real_parameters", "private_results",
    "internal_state", "weights", "coefficients",
}


class CrossValidationContractError(ValueError):
    """Raised when a cross-validation record violates its contract."""


def scan_forbidden_keys(value, path="$"):
    hits = []
    if isinstance(value, dict):
        for key, item in value.items():
            low = str(key).strip().lower()
            if low in FORBIDDEN_KEYS:
                hits.append(path + "." + str(key))
            hits.extend(scan_forbidden_keys(item, path + "." + str(key)))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            hits.extend(scan_forbidden_keys(item, path + "[" + str(index) + "]"))
    return hits


def validate_comparison_policy(policy: dict) -> None:
    if not isinstance(policy, dict) or set(policy) != {"policy_version", "mode"}:
        raise CrossValidationContractError("comparison_policy requires exactly policy_version and mode")
    if policy["policy_version"] != "1.0":
        raise CrossValidationContractError("unsupported comparison_policy version")
    if policy["mode"] not in POLICY_MODES:
        raise CrossValidationContractError("comparison_policy.mode must be DIGEST_EQUALITY or RESULT_CLASS")


def validate_independence(declaration: dict) -> None:
    required = {"status", "basis", "shared_data_sources", "shared_assumptions"}
    if not isinstance(declaration, dict) or set(declaration) != required:
        raise CrossValidationContractError(
            "independence_declaration requires exactly " + ", ".join(sorted(required))
        )
    if declaration["status"] not in INDEPENDENCE_STATUSES:
        raise CrossValidationContractError("invalid independence status")
    if not isinstance(declaration["basis"], str) or not declaration["basis"].strip():
        raise CrossValidationContractError("independence basis must be a non-empty string")
    for field in ("shared_data_sources", "shared_assumptions"):
        items = declaration[field]
        if not isinstance(items, list) or any(not isinstance(x, str) or not x.strip() for x in items):
            raise CrossValidationContractError(field + " must be a list of non-empty strings")
    shared = bool(declaration["shared_data_sources"] or declaration["shared_assumptions"])
    if declaration["status"] == "DECLARED_INDEPENDENT" and shared:
        raise CrossValidationContractError("declared independent but shared sources or assumptions are listed")
    if declaration["status"] == "SHARED_INPUTS_DISCLOSED" and not shared:
        raise CrossValidationContractError("shared-inputs status requires at least one disclosed shared item")


def validate_model_pair(record: dict) -> None:
    """Validate a model-pair comparison record; raise on any violation."""
    if not isinstance(record, dict):
        raise CrossValidationContractError("model-pair record must be an object")
    if find_private_fields(record) or scan_forbidden_keys(record):
        raise CrossValidationContractError("model-pair record contains private or forbidden fields")
    missing = [k for k in REQUIRED if k not in record]
    if missing:
        raise CrossValidationContractError("model-pair record missing keys: " + ", ".join(missing))
    extra = sorted(set(record) - set(REQUIRED))
    if extra:
        raise CrossValidationContractError("model-pair record has unsupported keys: " + ", ".join(extra))
    if record["schema_version"] != "1.0":
        raise CrossValidationContractError("unsupported cross-validation schema_version")
    if not isinstance(record["comparison_id"], str) or not SAFE_RE.match(record["comparison_id"]):
        raise CrossValidationContractError("comparison_id must be a safe public reference")
    a, b = record["model_a_reference"], record["model_b_reference"]
    for value in (a, b):
        if not isinstance(value, str) or not SAFE_RE.match(value):
            raise CrossValidationContractError("model references must be safe public references")
    if a == b:
        raise CrossValidationContractError("model_a_reference and model_b_reference must be distinct")
    if not isinstance(record["input_digest"], str) or not HEX64.match(record["input_digest"]):
        raise CrossValidationContractError("input_digest must be a 64-hex digest")
    digests = record["output_digests"]
    if not isinstance(digests, dict) or set(digests) != {a, b}:
        raise CrossValidationContractError("output_digests must map exactly the two model references")
    for value in digests.values():
        if not isinstance(value, str) or not HEX64.match(value):
            raise CrossValidationContractError("each output digest must be a 64-hex digest")
    validate_comparison_policy(record["comparison_policy"])
    validate_independence(record["independence_declaration"])
    limitations = record["limitations"]
    if not isinstance(limitations, list) or not limitations:
        raise CrossValidationContractError("limitations must be a non-empty list")
    if any(not isinstance(x, str) or not x.strip() for x in limitations):
        raise CrossValidationContractError("limitations entries must be non-empty strings")
    if record["review_status"] != "NOT_REVIEWED":
        raise CrossValidationContractError("record review_status must be NOT_REVIEWED")
