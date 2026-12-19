import json
from pathlib import Path
from oceanverify.engine import validate_state, validate_ep_combination, validate_record, verify_evidence, sha256_file, create_run_manifest, compute_outcome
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

# ---- V1.2.3 OVE-03: 7-stage DAG ----
def _dag7():
    return {"claim_ids":["C1"],"requirement_ids":["R1"],"model_ids":["M1"],"test_ids":["T1"],
            "evidence_ids":["E1"],"run_ids":["RUN1"],"review_ids":["REV1"],
            "run_version":"v1","review_version":"v1",
            "edges":[{"from":"C1","to":"R1"},{"from":"R1","to":"M1"},{"from":"M1","to":"T1"},
                     {"from":"T1","to":"E1"},{"from":"E1","to":"RUN1"},{"from":"RUN1","to":"REV1"}]}

def test_dag7_full_chain_passes():
    assert validate_traceability(_dag7()) == []

def test_dag7_duplicate_node_fails():
    g=_dag7(); g["model_ids"]=["M1","C1"]
    assert any("duplicate" in e for e in validate_traceability(g))

def test_dag7_level_skip_fails():
    g=_dag7(); g["edges"]=[{"from":"C1","to":"E1"}]
    assert any("level skip" in e for e in validate_traceability(g))

def test_dag7_backward_edge_fails():
    g=_dag7(); g["edges"][0]={"from":"R1","to":"C1"}
    assert any("backward" in e for e in validate_traceability(g))

def test_dag7_orphan_node_fails():
    g=_dag7(); g["model_ids"]=["M1","M2"]
    assert any("orphan node: M2" in e for e in validate_traceability(g))

def test_dag7_evidence_not_from_test_fails():
    g=_dag7(); g["edges"]=[e for e in g["edges"] if e["to"]!="E1"]
    errs=validate_traceability(g)
    assert any("evidence not produced by a test" in e for e in errs)

def test_dag7_review_version_mismatch_fails():
    g=_dag7(); g["review_version"]="v2"
    assert any("version mismatch" in e for e in validate_traceability(g))

def test_dag7_review_without_run_fails():
    g=_dag7(); g.pop("run_ids"); g["edges"]=[e for e in g["edges"] if e["to"]!="RUN1" and e["from"]!="RUN1"]
    assert any("without any run" in e for e in validate_traceability(g))

# ---- V1.2.3 OVE-05: non-forgeable PASS ----
def test_compute_outcome_pass_for_clean_demo():
    d=compute_outcome(DEMO, schema_path=str(SCHEMA))
    assert d["outcome"]=="PASS" and d["computed_by"]=="compute_outcome"
    assert d["digest"] and len(d["digest"])==64

def test_compute_outcome_blocks_bad_state():
    r=dict(DEMO); r["test_summary"]={"total":2,"passed":1,"failed":1,"blocked":0}
    d=compute_outcome(r, schema_path=str(SCHEMA))
    assert d["outcome"]=="BLOCKED" and "schema_and_rules" in d["blocking_channels"]

def test_manifest_pass_requires_decision():
    try:
        create_run_manifest("P","R","c",{"total":1,"passed":1,"failed":0,"blocked":0},[],"PASS")
    except ValueError:
        return
    assert False, "PASS without computed decision must be rejected"

def test_manifest_pass_with_matching_decision():
    d=compute_outcome(DEMO, schema_path=str(SCHEMA))
    m=create_run_manifest("P","R","c",{"total":1,"passed":1,"failed":0,"blocked":0},[],"PASS",decision=d)
    assert m["outcome"]=="PASS" and m["decision"]["digest"]==d["digest"]

def test_manifest_rejects_forged_decision():
    try:
        create_run_manifest("P","R","c",{"total":1,"passed":1,"failed":0,"blocked":0},[],"PASS",
                            decision={"outcome":"PASS","computed_by":"human"})
    except ValueError:
        return
    assert False, "forged decision must be rejected"

# ---- V1.2.3 P1: Adapter contract (public interface only) ----
def test_adapter_public_whitelist_filters_internals():
    from oceanverify.adapter import public_payload, PUBLIC_INPUT_FIELDS
    payload = {"model_id":"M","model_version":"v1","source_commit":"abc",
               "verification_requirements":[],"test_results":[],"evidence_digests":[],
               "sha256":"0"*64,"public_conclusion":"PASS",
               "internal_equation":"SECRET","control_law":"SECRET","material_ratio":"SECRET"}
    out = public_payload(payload)
    assert set(out)==set(PUBLIC_INPUT_FIELDS)
    assert "internal_equation" not in out and "control_law" not in out and "material_ratio" not in out

def test_adapter_protocol_is_runtime_checkable():
    from oceanverify.adapter import VerificationAdapter
    class Good:
        def validate_inputs(self, inputs): return []
        def model_identity(self): return {}
        def execute(self, inputs): return {}
        def validate_outputs(self, outputs): return []
        def export_evidence(self, outputs): return {}
        def reproduce(self, inputs, outputs): return {}
        def get_scope(self): return {}
    assert isinstance(Good(), VerificationAdapter)

# ---- V1.2.3 P1: automated report formats ----
def test_report_formats_render(tmp_path):
    from oceanverify.report import write_report, render_csv, render_html
    d=compute_outcome(DEMO, schema_path=str(SCHEMA))
    written=write_report(DEMO, d, tmp_path)
    assert written==["report.csv","report.html","report.json","sha256-manifest.txt"]
    assert "total,3" in render_csv(DEMO)
    html=render_html(DEMO, d)
    assert "Outcome:" in html and "Not an engineering acceptance certificate" in html
    assert (tmp_path/"report.json").exists()

def test_report_does_not_leak_parameters(tmp_path):
    from oceanverify.report import render_html, render_json
    d=compute_outcome(DEMO, schema_path=str(SCHEMA))
    blob=render_html(DEMO,d)+render_json(DEMO,d)
    # report renders only declared record fields; no parameter injection occurs
    assert "control_law" not in blob and "material_ratio" not in blob
