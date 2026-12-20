"""V1.2.6 OVE-14 / OVE-15 / OVE-16 / OVE-18 tests.

All fixtures are synthetic software-only data. No real project model,
engineering parameter, grid, time step, solver setting or private result is
included.
"""
import copy

import pytest

from oceanverify.convergence import (
    ConvergenceContractError,
    classify_convergence,
    compare_levels,
    create_convergence_report,
    validate_convergence,
    validate_convergence_report,
)
from oceanverify.cross_validation import (
    CrossValidationContractError,
    classify_agreement,
    compare_models,
    create_cross_validation_report,
    validate_cross_validation_report,
    validate_model_pair,
)
from oceanverify.dashboard import (
    ALLOWED_FIELDS,
    NOT_AVAILABLE,
    DashboardContractError,
    build_dashboard_record,
    validate_dashboard_record,
)
from oceanverify.uncertainty import (
    UncertaintyContractError,
    analyze_uncertainty,
    create_uncertainty_report,
    validate_uncertainty,
    validate_uncertainty_report,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


# ---- OVE-14 uncertainty ----

def make_uncertainty_record(mode="DECLARED_INDEPENDENT", assumptions=None):
    return {
        "analysis_id": "UA-DEMO-01",
        "schema_version": "1.0",
        "source_reference": "PUBLIC-REF-01",
        "method_id": "INTERVAL_ANALYSIS",
        "assumptions": assumptions if assumptions is not None else ["bounds from synthetic reference"],
        "input_reference": "PUBLIC-INPUT-01",
        "output_reference": "PUBLIC-OUTPUT-01",
        "correlation_policy": {"mode": mode, "statement": "synthetic declaration"},
        "limitations": ["synthetic software-only test fixture"],
        "review_status": "NOT_REVIEWED",
    }


class UncertaintyAdapter:
    def __init__(self, output=None, fail=False):
        self.calls = 0
        self._output = output
        self._fail = fail

    def analyze(self, record):
        self.calls += 1
        if self._fail:
            raise RuntimeError("synthetic failure")
        return self._output if self._output is not None else {
            "lower_bound": 1.0,
            "upper_bound": 2.0,
            "nominal": 1.5,
            "sample_count": 100,
            "unlisted_field": "dropped",
        }


def test_uncertainty_positive_whitelist_and_report():
    record = make_uncertainty_record()
    validate_uncertainty(record)
    result = analyze_uncertainty(UncertaintyAdapter(), record)
    assert result["analysis_status"] == "COMPLETED"
    assert result["review_status"] == "NOT_REVIEWED"
    assert "unlisted_field" not in result["summary"]
    report = create_uncertainty_report(result)
    validate_uncertainty_report(report)
    assert report["report_type"] == "UNCERTAINTY_ANALYSIS"
    assert "outcome" not in report


def test_uncertainty_requires_declared_correlation():
    record = make_uncertainty_record(mode="NOT_DECLARED")
    adapter = UncertaintyAdapter()
    result = analyze_uncertainty(adapter, record)
    assert result["analysis_status"] == "NOT_EVALUATED"
    assert result["reason"] == "CORRELATION_NOT_DECLARED"
    assert adapter.calls == 0


def test_uncertainty_missing_assumptions_rejected():
    record = make_uncertainty_record(assumptions=[])
    with pytest.raises(UncertaintyContractError):
        validate_uncertainty(record)
    result = analyze_uncertainty(UncertaintyAdapter(), record)
    assert result["analysis_status"] == "BLOCKED"
    assert result["reason"] == "INVALID_RECORD"


def test_uncertainty_blocks_private_output_and_forbidden_record():
    record = make_uncertainty_record()
    leaky = UncertaintyAdapter(output={"nominal": 1.0, "model_parameters": {"x": 1}})
    result = analyze_uncertainty(leaky, record)
    assert result["analysis_status"] == "BLOCKED"
    assert result["reason"] == "PRIVATE_FIELD_IN_OUTPUT"
    assert result["summary"] == {}

    bad = make_uncertainty_record()
    bad["grid"] = "synthetic"
    with pytest.raises(UncertaintyContractError):
        validate_uncertainty(bad)


def test_uncertainty_adapter_exception_blocked():
    result = analyze_uncertainty(UncertaintyAdapter(fail=True), make_uncertainty_record())
    assert result["analysis_status"] == "BLOCKED"
    assert result["reason"] == "ADAPTER_EXCEPTION:RuntimeError"
    assert result["adapter_invoked"] is True


# ---- OVE-15 convergence ----

def make_convergence_record():
    return {
        "study_id": "CV-DEMO-01",
        "schema_version": "1.0",
        "discretization_axis": "public-axis-label",
        "level_references": ["L1", "L2", "L3", "L4"],
        "observable_ids": ["obs-a"],
        "comparison_method": "OBSERVABLE_DIFFERENCE_RATIO",
        "acceptance_rule_reference": "RULE-REF-01",
        "source_revision": "a"*40,
        "limitations": ["synthetic software-only fixture"],
        "review_status": "NOT_REVIEWED",
    }


def level_results(values, obs="obs-a"):
    return [{"observable_id": obs, "level_id": "L%d" % (i + 1), "value": v}
            for i, v in enumerate(values)]


def test_convergence_converged_and_report():
    record = make_convergence_record()
    validate_convergence(record)
    policy = {"policy_version": "1.0", "method": "OBSERVABLE_DIFFERENCE_RATIO",
              "max_difference_ratio": 0.6}
    comparison = compare_levels(level_results([10.0, 11.0, 11.5, 11.75]), policy)
    assert comparison["comparison_status"] == "COMPARED"
    classification = classify_convergence(comparison)
    assert classification == "CONVERGED"
    report = create_convergence_report(record, comparison, classification)
    validate_convergence_report(report)
    assert report["classification"] == "CONVERGED"
    assert report["review_status"] == "NOT_REVIEWED"
    assert "outcome" not in report


def test_convergence_not_converged_and_insufficient():
    policy = {"policy_version": "1.0", "method": "OBSERVABLE_DIFFERENCE_RATIO",
              "max_difference_ratio": 0.5}
    growing = compare_levels(level_results([1.0, 3.0, 9.0, 27.0]), policy)
    assert classify_convergence(growing) == "NOT_CONVERGED"
    short = compare_levels(level_results([1.0, 2.0]), policy)
    assert classify_convergence(short) == "INSUFFICIENT_DATA"


def test_convergence_incomparable_and_not_evaluated():
    policy = {"policy_version": "1.0", "method": "OBSERVABLE_DIFFERENCE_RATIO",
              "max_difference_ratio": 0.5}
    mixed = level_results([1.0, 2.0, 3.0], obs="obs-a") + level_results([1.0, 2.0], obs="obs-b")
    result = compare_levels(mixed, policy)
    assert result["comparison_status"] == "INCOMPARABLE"
    assert classify_convergence(result) == "INCOMPARABLE"
    assert classify_convergence(None) == "NOT_EVALUATED"
    assert classify_convergence({"comparison_status": "NOT_EVALUATED"}) == "NOT_EVALUATED"


def test_convergence_policy_and_record_guards():
    with pytest.raises(ConvergenceContractError):
        compare_levels(level_results([1.0, 2.0, 3.0]), {"policy_version": "1.0"})
    bad = make_convergence_record()
    bad["grid"] = "synthetic"
    with pytest.raises(ConvergenceContractError):
        validate_convergence(bad)
    bad2 = make_convergence_record()
    bad2["review_status"] = "ACCEPTED"
    with pytest.raises(ConvergenceContractError):
        validate_convergence(bad2)


# ---- OVE-16 cross-validation ----

def make_pair_record(independence="DECLARED_INDEPENDENT"):
    shared = [] if independence != "SHARED_INPUTS_DISCLOSED" else ["public-dataset-x"]
    return {
        "comparison_id": "XV-DEMO-01",
        "schema_version": "1.0",
        "model_a_reference": "MODEL-A",
        "model_b_reference": "MODEL-B",
        "input_digest": DIGEST_A,
        "output_digests": {"MODEL-A": DIGEST_A, "MODEL-B": DIGEST_A},
        "comparison_policy": {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"},
        "independence_declaration": {
            "status": independence,
            "basis": "synthetic declaration",
            "shared_data_sources": shared,
            "shared_assumptions": [],
        },
        "limitations": ["synthetic software-only fixture"],
        "review_status": "NOT_REVIEWED",
    }


def test_cross_validation_agree_and_report():
    record = make_pair_record()
    validate_model_pair(record)
    model_a = {"model_reference": "MODEL-A", "model_version": "v1", "output_digest": DIGEST_A}
    model_b = {"model_reference": "MODEL-B", "model_version": "v1", "output_digest": DIGEST_A}
    policy = {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"}
    comparison = compare_models(model_a, model_b, policy)
    assert comparison["comparison_status"] == "COMPARED"
    assert comparison["agreement"] == "AGREE"
    classification = classify_agreement(comparison)
    assert classification["classification"] == "AGREE"
    assert classification["agreement_does_not_establish_correctness"] is True
    report = create_cross_validation_report(record, comparison, classification)
    validate_cross_validation_report(report)
    assert report["review_status"] == "NOT_REVIEWED"
    assert "outcome" not in report


def test_cross_validation_disagree_and_same_model():
    policy = {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"}
    model_a = {"model_reference": "MODEL-A", "model_version": "v1", "output_digest": DIGEST_A}
    model_b = {"model_reference": "MODEL-B", "model_version": "v1", "output_digest": DIGEST_B}
    comparison = compare_models(model_a, model_b, policy)
    assert comparison["agreement"] == "DISAGREE"
    classification = classify_agreement(comparison)
    assert classification["classification"] == "DISAGREE"
    assert classification["disagreement_does_not_select_model"] is True
    assert "correct_model" not in classification

    same = compare_models(model_a, dict(model_a), policy)
    assert same["comparison_status"] == "INCOMPARABLE"
    assert classify_agreement(same)["classification"] == "NOT_COMPARABLE"


def test_cross_validation_independence_rules():
    undeclared = make_pair_record(independence="NOT_DECLARED")
    validate_model_pair(undeclared)
    comparison = {"comparison_status": "COMPARED", "agreement": "AGREE", "mode": "DIGEST_EQUALITY",
                  "compared_fields": ["output_digest"], "reason": "OK"}
    classification = classify_agreement(comparison)
    with pytest.raises(CrossValidationContractError):
        create_cross_validation_report(undeclared, comparison, classification)

    bad = make_pair_record(independence="DECLARED_INDEPENDENT")
    bad["independence_declaration"]["shared_data_sources"] = ["public-dataset-x"]
    with pytest.raises(CrossValidationContractError):
        validate_model_pair(bad)

    bad2 = make_pair_record(independence="SHARED_INPUTS_DISCLOSED")
    bad2["independence_declaration"]["shared_data_sources"] = []
    with pytest.raises(CrossValidationContractError):
        validate_model_pair(bad2)


def test_cross_validation_blocks_private_and_forbidden_fields():
    bad = make_pair_record()
    bad["model_internals"] = "synthetic"
    with pytest.raises(CrossValidationContractError):
        validate_model_pair(bad)
    policy = {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"}
    leaky = {"model_reference": "MODEL-A", "model_version": "v1", "output_digest": DIGEST_A,
             "private_params": {"x": 1}}
    with pytest.raises(CrossValidationContractError):
        compare_models(leaky, {"model_reference": "MODEL-B", "model_version": "v1",
                               "output_digest": DIGEST_A}, policy)


# ---- OVE-18 dashboard ----

def test_dashboard_whitelist_and_missing_fields():
    readings = {
        "VERSION": "1.2.6",
        "source_commit": "a"*40,
        "ci_status": "success",
        "test_summary": {"total": 80, "passed": 80, "failed": 0, "blocked": 0, "private_key": "x"},
        "gate_summary": {"status": "completed", "passed": 60, "total": 60, "internal_path": "x"},
        "schema_version": "1.0",
        "traceability_summary": {"claims": 1, "status": "OK"},
        "evidence_id": "registry/SHA256SUMS",
        "artifact_sha256": DIGEST_A,
        "signature_status": "NOT_SIGNED",
        "replay_status": "COMPLETED",
        "review_status": "NOT_REVIEWED",
        "verification_scope": "PUBLIC_METHOD_ANALYSIS",
        "checked_at": "2026-12-20T00:00:00Z",
        "private_params": {"x": 1},
        "control_law": "synthetic",
        "internal_path": "C:\\private\\model",
    }
    record = build_dashboard_record(readings)
    validate_dashboard_record(record)
    assert set(record) == set(ALLOWED_FIELDS)
    assert "private_params" not in record and "control_law" not in record
    assert "private_key" not in record["test_summary"]
    assert "internal_path" not in record["gate_summary"]
    assert "outcome" not in record

    sparse = build_dashboard_record({"VERSION": "1.2.6"})
    assert sparse["VERSION"] == "1.2.6"
    assert sparse["ci_status"] == NOT_AVAILABLE
    assert sparse["test_summary"] == NOT_AVAILABLE


def test_dashboard_rejects_unlisted_and_path_values():
    record = build_dashboard_record({})
    record["extra_field"] = "x"
    with pytest.raises(DashboardContractError):
        validate_dashboard_record(record)

    filtered = build_dashboard_record({"source_commit": "C:\\private\\model", "ci_status": "x\ny"})
    assert filtered["source_commit"] == NOT_AVAILABLE
    assert filtered["ci_status"] == NOT_AVAILABLE
