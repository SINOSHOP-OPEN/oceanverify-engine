"""OVE-15 public convergence report (V1.2.6) — whitelist only.

States the convergence classification for the declared public observable and
acceptance-rule reference. It never asserts physical validity.
"""
from __future__ import annotations

from ..replay.contract import find_private_fields
from .comparator import CONVERGENCE_CLASSES
from .contract import ConvergenceContractError, validate_convergence

REPORT_FIELDS = (
    "report_type",
    "schema_version",
    "study_id",
    "discretization_axis",
    "level_references",
    "observable_ids",
    "comparison_method",
    "acceptance_rule_reference",
    "source_revision",
    "classification",
    "comparison",
    "limitations",
    "review_status",
    "verification_scope",
    "disclaimer",
)
DISCLAIMER = (
    "Numerical convergence of the declared public observable under the stated rule means only "
    "that the numeric criterion was met; it does not establish model physical correctness, is "
    "not a physical validation and proves nothing about structural safety or compliance.",
    "No engineering grid, time-step configuration, solver-specific parameter or private result is published.",
    "Review status is NOT_REVIEWED until a separate independent review record exists.",
)


def create_convergence_report(record: dict, comparison: dict, classification: str) -> dict:
    validate_convergence(record)
    if not isinstance(comparison, dict):
        raise ConvergenceContractError("comparison must be an object")
    if classification not in CONVERGENCE_CLASSES:
        raise ConvergenceContractError("invalid convergence classification")
    if find_private_fields(comparison):
        raise ConvergenceContractError("comparison contains private fields")
    if comparison.get("comparison_status") == "COMPARED" and classification == "NOT_EVALUATED":
        raise ConvergenceContractError("a compared result cannot be classified NOT_EVALUATED")
    report = {
        "report_type": "CONVERGENCE_STUDY",
        "schema_version": "1.0",
        "study_id": record["study_id"],
        "discretization_axis": record["discretization_axis"],
        "level_references": list(record["level_references"]),
        "observable_ids": list(record["observable_ids"]),
        "comparison_method": record["comparison_method"],
        "acceptance_rule_reference": record["acceptance_rule_reference"],
        "source_revision": record["source_revision"],
        "classification": classification,
        "comparison": {
            "comparison_status": comparison.get("comparison_status", "NOT_EVALUATED"),
            "level_order": list(comparison.get("level_order", [])),
            "max_difference_ratio": comparison.get("max_difference_ratio"),
            "reason": comparison.get("reason", ""),
            "observables": comparison.get("observables", {}),
        },
        "limitations": list(record["limitations"]),
        "review_status": "NOT_REVIEWED",
        "verification_scope": "PUBLIC_CONVERGENCE_STUDY",
        "disclaimer": list(DISCLAIMER),
    }
    validate_convergence_report(report)
    return report


def validate_convergence_report(report: dict) -> None:
    if not isinstance(report, dict):
        raise ConvergenceContractError("convergence report must be an object")
    if find_private_fields(report):
        raise ConvergenceContractError("convergence report contains private fields")
    missing = [k for k in REPORT_FIELDS if k not in report]
    if missing:
        raise ConvergenceContractError("convergence report missing keys: " + ", ".join(missing))
    extra = sorted(set(report) - set(REPORT_FIELDS))
    if extra:
        raise ConvergenceContractError("convergence report has unsupported keys: " + ", ".join(extra))
    if report["report_type"] != "CONVERGENCE_STUDY":
        raise ConvergenceContractError("invalid report_type")
    if report["classification"] not in CONVERGENCE_CLASSES:
        raise ConvergenceContractError("invalid classification")
    if report["review_status"] != "NOT_REVIEWED":
        raise ConvergenceContractError("report review_status must be NOT_REVIEWED")
    if report["verification_scope"] != "PUBLIC_CONVERGENCE_STUDY":
        raise ConvergenceContractError("invalid verification_scope")
    if "outcome" in report:
        raise ConvergenceContractError("convergence report must not carry an outcome field")
