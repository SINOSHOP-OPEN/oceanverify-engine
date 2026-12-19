"""OVE-15 convergence study contract (V1.2.6).

A convergence study record references public discretization axis labels,
public levels and public observable identifiers. Actual engineering meshes,
time-step configurations, solver-specific parameters, private results and
material that could reveal model accuracy are rejected. Numerical convergence
is never interpreted as physical validity.
"""
from __future__ import annotations

import re

from ..replay.contract import find_private_fields

SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
COMPARISON_METHODS = {"OBSERVABLE_DIFFERENCE_RATIO"}
REQUIRED = (
    "study_id",
    "schema_version",
    "discretization_axis",
    "level_references",
    "observable_ids",
    "comparison_method",
    "acceptance_rule_reference",
    "source_revision",
    "limitations",
    "review_status",
)
FORBIDDEN_KEYS = {
    "grid", "mesh", "grid_size", "mesh_size", "timestep", "time_step", "dt",
    "solver_params", "solver_parameters", "material", "geometry", "calibration",
    "control_law", "model_parameters", "real_parameters", "private_results",
}


class ConvergenceContractError(ValueError):
    """Raised when a convergence study record violates its contract."""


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


def _safe_list(value, field, minimum):
    if not isinstance(value, list) or len(value) < minimum:
        raise ConvergenceContractError(field + " must be a list with at least " + str(minimum) + " entries")
    for item in value:
        if not isinstance(item, str) or not SAFE_RE.match(item):
            raise ConvergenceContractError(field + " entries must be safe public labels")
    if len(set(value)) != len(value):
        raise ConvergenceContractError(field + " entries must be unique")


def validate_convergence(record: dict) -> None:
    """Validate a convergence study record; raise on any violation."""
    if not isinstance(record, dict):
        raise ConvergenceContractError("convergence record must be an object")
    if find_private_fields(record) or scan_forbidden_keys(record):
        raise ConvergenceContractError("convergence record contains private or forbidden fields")
    missing = [k for k in REQUIRED if k not in record]
    if missing:
        raise ConvergenceContractError("convergence record missing keys: " + ", ".join(missing))
    extra = sorted(set(record) - set(REQUIRED))
    if extra:
        raise ConvergenceContractError("convergence record has unsupported keys: " + ", ".join(extra))
    if record["schema_version"] != "1.0":
        raise ConvergenceContractError("unsupported convergence schema_version")
    for field in ("study_id", "discretization_axis", "acceptance_rule_reference", "source_revision"):
        value = record[field]
        if not isinstance(value, str) or not SAFE_RE.match(value):
            raise ConvergenceContractError(field + " must be a safe public reference")
    _safe_list(record["level_references"], "level_references", 2)
    _safe_list(record["observable_ids"], "observable_ids", 1)
    if record["comparison_method"] not in COMPARISON_METHODS:
        raise ConvergenceContractError("unsupported comparison_method")
    limitations = record["limitations"]
    if not isinstance(limitations, list) or not limitations:
        raise ConvergenceContractError("limitations must be a non-empty list")
    if any(not isinstance(x, str) or not x.strip() for x in limitations):
        raise ConvergenceContractError("limitations entries must be non-empty strings")
    if record["review_status"] != "NOT_REVIEWED":
        raise ConvergenceContractError("record review_status must be NOT_REVIEWED")
