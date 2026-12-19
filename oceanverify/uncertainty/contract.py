"""OVE-14 uncertainty analysis contract (V1.2.6).

Generic, project-agnostic record for public uncertainty analysis. It carries
references to public inputs/outputs, declared assumptions and methods only.
Real project parameters, calibration values, exclusive distributions, private
inputs, control rules and statistics that could reconstruct a core model are
rejected.

Independence of uncertain inputs is never assumed: unless the correlation
policy is explicitly declared, analysis returns NOT_EVALUATED.
"""
from __future__ import annotations

import re

from ..replay.contract import find_private_fields

TEXT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
METHODS = {
    "INTERVAL_ANALYSIS",
    "RANDOM_SAMPLING",
    "SENSITIVITY_ANALYSIS",
    "SCENARIO_COMPARISON",
}
CORRELATION_MODES = {"DECLARED_INDEPENDENT", "EXPLICIT_DEPENDENCE", "NOT_DECLARED"}
REQUIRED = (
    "analysis_id",
    "schema_version",
    "source_reference",
    "method_id",
    "assumptions",
    "input_reference",
    "output_reference",
    "correlation_policy",
    "limitations",
    "review_status",
)
FORBIDDEN_KEYS = {
    "grid", "mesh", "timestep", "time_step", "solver_params", "solver_parameters",
    "material", "geometry", "calibration", "control_law", "model_parameters",
    "real_parameters", "exclusive_distribution", "private_inputs",
}


class UncertaintyContractError(ValueError):
    """Raised when an uncertainty record violates its contract."""


def _scan_forbidden(value, path="$"):
    hits = []
    if isinstance(value, dict):
        for key, item in value.items():
            low = str(key).strip().lower()
            if low in FORBIDDEN_KEYS:
                hits.append(path + "." + str(key))
            hits.extend(_scan_forbidden(item, path + "." + str(key)))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            hits.extend(_scan_forbidden(item, path + "[" + str(index) + "]"))
    return hits


def _check_text_list(value, field):
    if not isinstance(value, list) or not value:
        raise UncertaintyContractError(field + " must be a non-empty list")
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise UncertaintyContractError(field + " entries must be non-empty strings")


def validate_uncertainty(record: dict) -> None:
    """Validate an uncertainty analysis record; raise on any violation."""
    if not isinstance(record, dict):
        raise UncertaintyContractError("uncertainty record must be an object")
    if find_private_fields(record) or _scan_forbidden(record):
        raise UncertaintyContractError("uncertainty record contains private or forbidden fields")
    missing = [k for k in REQUIRED if k not in record]
    if missing:
        raise UncertaintyContractError("uncertainty record missing keys: " + ", ".join(missing))
    extra = sorted(set(record) - set(REQUIRED))
    if extra:
        raise UncertaintyContractError("uncertainty record has unsupported keys: " + ", ".join(extra))
    if record["schema_version"] != "1.0":
        raise UncertaintyContractError("unsupported uncertainty schema_version")
    for field in ("analysis_id", "source_reference", "input_reference", "output_reference"):
        value = record[field]
        if not isinstance(value, str) or not TEXT_RE.match(value):
            raise UncertaintyContractError(field + " must be a safe public reference")
    if record["method_id"] not in METHODS:
        raise UncertaintyContractError("method_id must be one of " + ", ".join(sorted(METHODS)))
    _check_text_list(record["assumptions"], "assumptions")
    _check_text_list(record["limitations"], "limitations")
    policy = record["correlation_policy"]
    if not isinstance(policy, dict) or set(policy) != {"mode", "statement"}:
        raise UncertaintyContractError("correlation_policy requires exactly mode and statement")
    if policy["mode"] not in CORRELATION_MODES:
        raise UncertaintyContractError("invalid correlation_policy.mode")
    if not isinstance(policy["statement"], str) or not policy["statement"].strip():
        raise UncertaintyContractError("correlation_policy.statement must be non-empty")
    if record["review_status"] != "NOT_REVIEWED":
        raise UncertaintyContractError("record review_status must be NOT_REVIEWED")
