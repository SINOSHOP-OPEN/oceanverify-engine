"""OVE-14 public uncertainty report (V1.2.6) — whitelist only."""
from __future__ import annotations

from .analyzer import ALLOWED_SUMMARY_KEYS, validate_uncertainty_result
from ..replay.contract import find_private_fields
from .contract import UncertaintyContractError

REPORT_FIELDS = (
    "report_type",
    "schema_version",
    "analysis_id",
    "method_id",
    "analysis_status",
    "summary",
    "reason",
    "correlation_policy",
    "limitations",
    "review_status",
    "verification_scope",
    "disclaimer",
)
DISCLAIMER = (
    "This is a method-layer analysis record only: it does not quantify real engineering "
    "uncertainty and describes only the declared public method and assumptions.",
    "Uncertainty results do not establish physical validity, structural safety or regulatory compliance.",
    "Review status is NOT_REVIEWED until a separate independent review record exists.",
)


def create_uncertainty_report(result: dict) -> dict:
    """Create a whitelisted public report from an analysis result."""
    validate_uncertainty_result(result)
    summary = {k: v for k, v in result["summary"].items() if k in ALLOWED_SUMMARY_KEYS}
    report = {
        "report_type": "UNCERTAINTY_ANALYSIS",
        "schema_version": "1.0",
        "analysis_id": result.get("analysis_id", ""),
        "method_id": result.get("method_id", ""),
        "analysis_status": result["analysis_status"],
        "summary": summary,
        "reason": result.get("reason", ""),
        "correlation_policy": dict(result.get("correlation_policy", {})),
        "limitations": list(result.get("limitations", [])),
        "review_status": "NOT_REVIEWED",
        "verification_scope": "PUBLIC_METHOD_ANALYSIS",
        "disclaimer": list(DISCLAIMER),
    }
    validate_uncertainty_report(report)
    return report


def validate_uncertainty_report(report: dict) -> None:
    if not isinstance(report, dict):
        raise UncertaintyContractError("uncertainty report must be an object")
    if find_private_fields(report):
        raise UncertaintyContractError("uncertainty report contains private fields")
    missing = [k for k in REPORT_FIELDS if k not in report]
    if missing:
        raise UncertaintyContractError("uncertainty report missing keys: " + ", ".join(missing))
    extra = sorted(set(report) - set(REPORT_FIELDS))
    if extra:
        raise UncertaintyContractError("uncertainty report has unsupported keys: " + ", ".join(extra))
    if report["report_type"] != "UNCERTAINTY_ANALYSIS":
        raise UncertaintyContractError("invalid report_type")
    if report["review_status"] != "NOT_REVIEWED":
        raise UncertaintyContractError("report review_status must be NOT_REVIEWED")
    if report["verification_scope"] != "PUBLIC_METHOD_ANALYSIS":
        raise UncertaintyContractError("invalid verification_scope")
    summary = report["summary"]
    if not isinstance(summary, dict) or set(summary) - ALLOWED_SUMMARY_KEYS:
        raise UncertaintyContractError("summary contains non-whitelisted keys")
    if not isinstance(report["limitations"], list) or not report["limitations"]:
        raise UncertaintyContractError("limitations must be a non-empty list")
    if "outcome" in report:
        raise UncertaintyContractError("uncertainty report must not carry an outcome field")
