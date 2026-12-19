"""OVE-16 cross-model comparator and agreement classifier (V1.2.6).

Compares only case-specific public metadata: model reference, version, output
digest and (optionally) result class. Agreement never establishes correctness;
disagreement never selects either model as correct.
"""
from __future__ import annotations

import re

from ..replay.contract import find_private_fields
from .contract import (
    HEX64,
    SAFE_RE,
    CrossValidationContractError,
    validate_comparison_policy,
)

MODEL_REQUIRED = ("model_reference", "model_version", "output_digest")


def _validate_model(model: dict, label: str) -> None:
    if not isinstance(model, dict):
        raise CrossValidationContractError(label + " must be an object")
    if find_private_fields(model):
        raise CrossValidationContractError(label + " contains private fields")
    allowed = set(MODEL_REQUIRED) | {"result_class"}
    missing = [k for k in MODEL_REQUIRED if k not in model]
    if missing:
        raise CrossValidationContractError(label + " missing keys: " + ", ".join(missing))
    extra = sorted(set(model) - allowed)
    if extra:
        raise CrossValidationContractError(label + " has unsupported keys: " + ", ".join(extra))
    if not isinstance(model["model_reference"], str) or not SAFE_RE.match(model["model_reference"]):
        raise CrossValidationContractError(label + " has an invalid model_reference")
    if not isinstance(model["model_version"], str) or not SAFE_RE.match(model["model_version"]):
        raise CrossValidationContractError(label + " has an invalid model_version")
    if not isinstance(model["output_digest"], str) or not HEX64.match(model["output_digest"]):
        raise CrossValidationContractError(label + " output_digest must be 64-hex")


def compare_models(model_a: dict, model_b: dict, policy: dict) -> dict:
    """Compare two public model summaries under an explicit policy."""
    validate_comparison_policy(policy)
    _validate_model(model_a, "model_a")
    _validate_model(model_b, "model_b")
    mode = policy["mode"]
    base = {
        "comparison_status": "INCOMPARABLE",
        "agreement": "NOT_APPLICABLE",
        "mode": mode,
        "compared_fields": [],
        "model_a_reference": model_a["model_reference"],
        "model_b_reference": model_b["model_reference"],
        "reason": "",
    }
    if model_a["model_reference"] == model_b["model_reference"]:
        base["reason"] = "SAME_MODEL_REFERENCE"
        return base
    if mode == "DIGEST_EQUALITY":
        fields = ["output_digest"]
        same = model_a["output_digest"] == model_b["output_digest"]
    else:
        if "result_class" not in model_a or "result_class" not in model_b:
            base["comparison_status"] = "NOT_EVALUATED"
            base["reason"] = "RESULT_CLASS_MISSING"
            return base
        for model in (model_a, model_b):
            value = model["result_class"]
            if not isinstance(value, str) or not SAFE_RE.match(value):
                base["comparison_status"] = "NOT_EVALUATED"
                base["reason"] = "INVALID_RESULT_CLASS"
                return base
        fields = ["result_class"]
        same = model_a["result_class"] == model_b["result_class"]

    return {
        "comparison_status": "COMPARED",
        "agreement": "AGREE" if same else "DISAGREE",
        "mode": mode,
        "compared_fields": fields,
        "model_a_reference": model_a["model_reference"],
        "model_b_reference": model_b["model_reference"],
        "reason": "OK",
    }


def classify_agreement(comparison: dict) -> dict:
    """Classify agreement with explicit boundaries (no correctness claim)."""
    if not isinstance(comparison, dict):
        classification = "NOT_EVALUATED"
    else:
        status = comparison.get("comparison_status")
        if status == "INCOMPARABLE":
            classification = "NOT_COMPARABLE"
        elif status == "NOT_EVALUATED" or status is None:
            classification = "NOT_EVALUATED"
        elif status == "COMPARED":
            agreement = comparison.get("agreement")
            if agreement == "AGREE":
                classification = "AGREE"
            elif agreement == "DISAGREE":
                classification = "DISAGREE"
            else:
                classification = "NOT_EVALUATED"
        else:
            classification = "NOT_EVALUATED"
    return {
        "classification": classification,
        "agreement_does_not_establish_correctness": True,
        "disagreement_does_not_select_model": True,
        "review_status": "NOT_REVIEWED",
    }
