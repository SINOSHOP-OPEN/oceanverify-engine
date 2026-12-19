import json
from pathlib import Path
from oceanverify.engine import validate_state, validate_ep_combination, validate_record, verify_evidence, sha256_file, create_run_manifest
from oceanverify.traceability import validate_traceability

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/verification.schema.json"
DEMO = json.loads((ROOT / "examples/demo/verification.json").read_text())

def test_demo_record_schema_and_rules():
    assert validate_record(DEMO, SCHEMA) == []

def test_pass_cannot_be_not_run():
    r = dict(DEMO); r["execution_status"] = "NOT_RUN"
    assert any("COMPLETED" in e for e in validate_state(r))

def test_pass_cannot_have_failed_tests():
    r = dict(DEMO); r["test_summary"] = {"total": 1, "passed": 0, "failed": 1, "blocked": 0}
    assert any("zero failed" in e for e in validate_state(r))

def test_e5_requires_p5_and_review():
    r = dict(DEMO); r["e_level"] = "E5"; r["p_level"] = "P3"
    errors = validate_ep_combination(r)
    assert any("P5" in e for e in errors)
    assert any("independent review" in e for e in errors)

def test_hash_and_size_are_verified():
    ev = DEMO["evidence"]
    assert verify_evidence(ROOT / "examples/demo", ev) == []

def test_tampered_evidence_fails():
    ev = [dict(DEMO["evidence"][0], sha256="0" * 64)]
    assert any("hash mismatch" in e for e in verify_evidence(ROOT / "examples/demo", ev))

def test_path_traversal_rejected():
    ev = [dict(DEMO["evidence"][0], path="../outside.txt")]
    assert any("unsafe" in e for e in verify_evidence(ROOT / "examples/demo", ev))

def test_claim_to_evidence_traceability():
    graph = {"claim_ids":["C1"],"requirement_ids":["R1"],"model_ids":["M1"],"test_ids":["T1"],"evidence_ids":["E1"],
             "edges":[{"from":"C1","to":"R1"},{"from":"R1","to":"M1"},{"from":"M1","to":"T1"},{"from":"T1","to":"E1"}]}
    assert validate_traceability(graph) == []

def test_missing_evidence_path_fails():
    graph = {"claim_ids":["C1"],"requirement_ids":["R1"],"model_ids":["M1"],"test_ids":["T1"],"evidence_ids":["E1"],"edges":[]}
    assert any("no evidence path" in e for e in validate_traceability(graph))

# ---- OVE-01: PASS statistic consistency ----
def test_pass_requires_passed_equals_total():
    r = dict(DEMO); r["test_summary"] = {"total": 5, "passed": 3, "failed": 0, "blocked": 0}
    assert any("passed == total" in e for e in validate_state(r))

def test_total_must_equal_sum_of_components():
    r = dict(DEMO); r["test_summary"] = {"total": 5, "passed": 3, "failed": 1, "blocked": 0}
    assert any("total != passed + failed + blocked" in e for e in validate_state(r))

# ---- OVE-02: E/P evidence kinds ----
def test_e3_requires_convergence_and_physical_check():
    r = dict(DEMO); r["e_level"] = "E3"; r["p_level"] = "P3"
    errors = validate_ep_combination(r)
    assert any("convergence evidence" in e for e in errors)
    assert any("physical-check evidence" in e for e in errors)

def test_e4_requires_directed_traceability_graph():
    r = dict(DEMO); r["e_level"] = "E4"; r["p_level"] = "P3"
    r["evidence_kinds"] = ["convergence", "physical_check"]
    errors = validate_ep_combination(r)
    assert any("directed traceability graph" in e for e in errors)

# ---- OVE-03: directed chain order ----
def test_traceability_requires_stage_order():
    graph = {"claim_ids":["C1"],"requirement_ids":["R1"],"model_ids":["M1"],"test_ids":["T1"],"evidence_ids":["E1"],
             "edges":[{"from":"C1","to":"E1"}]}
    errors = validate_traceability(graph)
    assert any("no directed edge" in e for e in errors)

# ---- OVE-05: no implicit PASS default ----
def test_manifest_outcome_is_mandatory():
    import inspect
    sig = inspect.signature(create_run_manifest)
    assert sig.parameters["outcome"].default is inspect.Parameter.empty

def test_manifest_rejects_invalid_outcome():
    try:
        create_run_manifest("P","R","c",{"total":1,"passed":1,"failed":0,"blocked":0},[],"MAYBE")
    except ValueError:
        return
    assert False, "invalid outcome must be rejected"
