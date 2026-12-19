"""OVE-16 public cross-validation report (V1.2.6) — whitelist only."""
from __future__ import annotations

from ..replay.contract import find_private_fields
from .contract import CrossValidationContractError, validate_model_pair

REPORT_FIELDS = (
    "report_type",
    "schema_version",
    "comparison_id",
    "model_a_reference",
    "model_b_reference",
    "input_digest",
    "output_digests",
    "comparison_policy",
    "independence_declaration",
    "comparison",
    "classification",
    "limitations",
    "review_status",
    "verification_scope",
    "disclaimer",
)
CLASSIFICATIONS = {"AGREE", "DISAGREE", "NOT_COMPARABLE", "NOT_EVALUATED"}
DISCLAIMER = (
    "AGREE and DISAGREE are comparison results only. Agreement between models does not establish "
    "that either model is correct, and disagreement does not select either model as correct.",
    "Independence is never assumed: when shared data sources or common assumptions are not "
    "explicitly disclosed, the models must not be described as independent.",
    "Adjudication requires separate independent evidence; review status is NOT_REVIEWED until a "
    "separate independent review record exists.",
)


def create_cross_validation_report(record: dict, comparison: dict, classification: dict) -> dict:
    validate_model_pair(record)
    if not isinstance(comparison, dict) or not isinstance(classification, dict):
        raise CrossValidationContractError("comparison and classification must be objects")
    if find_private_fields(comparison) or find_private_fields(classification):
        raise CrossValidationContractError("cross-validation inputs contain private fields")
    kind = classification.get("classification")
    if kind not in CLASSIFICATIONS:
        raise CrossValidationContractError("invalid classification")
    if record["independence_declaration"]["status"] == "NOT_DECLARED" and kind != "NOT_EVALUATED":
        raise CrossValidationContractError(
            "independence not declared: comparison cannot be recorded as evaluated"
        )
    if record["comparison_policy"]["mode"] not in ("DIGEST_EQUALITY", "RESULT_CLASS"):
        raise CrossValidationContractError("unsupported comparison policy in record")
    report = {
        "report_type": "CROSS_MODEL_COMPARISON",
        "schema_version": "1.0",
        "comparison_id": record["comparison_id"],
        "model_a_reference": record["model_a_reference"],
        "model_b_reference": record["model_b_reference"],
        "input_digest": record["input_digest"],
        "output_digests": dict(record["output_digests"]),
        "comparison_policy": dict(record["comparison_policy"]),
        "independence_declaration": {
            "status": record["independence_declaration"]["status"],
            "basis": record["independence_declaration"]["basis"],
            "shared_data_sources": list(record["independence_declaration"]["shared_data_sources"]),
            "shared_assumptions": list(record["independence_declaration"]["shared_assumptions"]),
        },
        "comparison": {
            "comparison_status": comparison.get("comparison_status", "NOT_EVALUATED"),
            "agreement": comparison.get("agreement", "NOT_APPLICABLE"),
            "mode": comparison.get("mode", ""),
            "compared_fields": list(comparison.get("compared_fields", [])),
            "reason": comparison.get("reason", ""),
        },
        "classification": {
            "classification": kind,
            "agreement_does_not_establish_correctness": True,
            "disagreement_does_not_select_model": True,
            "review_status": "NOT_REVIEWED",
        },
        "limitations": list(record["limitations"]),
        "review_status": "NOT_REVIEWED",
        "verification_scope": "PUBLIC_CROSS_MODEL_COMPARISON",
        "disclaimer": list(DISCLAIMER),
    }
    validate_cross_validation_report(report)
    return report


def validate_cross_validation_report(report: dict) -> None:
    if not isinstance(report, dict):
        raise CrossValidationContractError("cross-validation report must be an object")
    if find_private_fields(report):
        raise CrossValidationContractError("cross-validation report contains private fields")
    missing = [k for k in REPORT_FIELDS if k not in report]
    if missing:
        raise CrossValidationContractError("cross-validation report missing keys: " + ", ".join(missing))
    extra = sorted(set(report) - set(REPORT_FIELDS))
    if extra:
        raise CrossValidationContractError("cross-validation report has unsupported keys: " + ", ".join(extra))
    if report["report_type"] != "CROSS_MODEL_COMPARISON":
        raise CrossValidationContractError("invalid report_type")
    if report["review_status"] != "NOT_REVIEWED":
        raise CrossValidationContractError("report review_status must be NOT_REVIEWED")
    if report["verification_scope"] != "PUBLIC_CROSS_MODEL_COMPARISON":
        raise CrossValidationContractError("invalid verification_scope")
    kind = report["classification"].get("classification") if isinstance(report["classification"], dict) else None
    if kind not in CLASSIFICATIONS:
        raise CrossValidationContractError("invalid classification")
    if "outcome" in report:
        raise CrossValidationContractError("cross-validation report must not carry an outcome field")
