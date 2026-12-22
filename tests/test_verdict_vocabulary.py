"""OVC-11 round 29 (R29-02) and round 30 (R30-01): vocabulary stays distinct.

A test count, a CI platform status and a tool-local OK string are not project
evidence verdicts. The evidence verdict uses only MATCH / MISMATCH /
INDETERMINATE / BLOCKED. The published vocabulary records this rule, the
machine-report replacement for the forbidden ALL_CHECKS=PASS line, the scope of
CHECK_RESULT, and the ban on aggregating domains into higher-level assurance.

Only the Python standard library is used. No network, no credentials.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VOCAB = ROOT / "standards" / "verdict-vocabulary.json"


def _load():
    return json.loads(VOCAB.read_text(encoding="utf-8"))


def test_the_published_vocabulary_is_present_and_well_formed():
    v = _load()
    assert v["schema"] == "OV-VERDICT-VOCABULARY-2"
    assert set(v["domains"]) == {"TEST_COUNT", "CI_PLATFORM_STATUS",
                                 "TOOL_LOCAL_RESULT", "EVIDENCE_VERDICT"}


def test_only_the_evidence_domain_is_a_project_verdict():
    v = _load()
    for name, domain in v["domains"].items():
        if name == "EVIDENCE_VERDICT":
            assert domain["is_project_verdict"] is True
        else:
            assert domain["is_project_verdict"] is False


def test_pass_is_forbidden_as_an_evidence_state():
    v = _load()
    ev = v["domains"]["EVIDENCE_VERDICT"]
    assert ev["allowed_states"] == ["MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED"]
    assert "PASS" in ev["forbidden_states"]
    assert "PASS" not in ev["allowed_states"]


def test_all_checks_pass_is_a_forbidden_machine_line():
    v = _load()
    rule = v["machine_report_rule"]
    assert rule["forbidden_line"] == "ALL_CHECKS=PASS"
    assert rule["replacement"]["count_line"] == "CHECKS_COMPLETED=<n>/<n>"
    assert rule["replacement"]["verdict_line"] == "CHECK_RESULT=<state>"


def test_promotion_rules_are_recorded():
    v = _load()
    joined = " ".join(v["never_promoted"])
    assert "source_map_status=CURRENT" in joined
    assert "record-level MATCH" in joined
    assert v["unjudged_fields"] == ["engineering_validity", "trust_verification_status",
                                    "publisher_trust"]


# --- R30-01: CHECK_RESULT scope and the no-aggregation rule -----------------

def test_check_result_is_scoped_to_a_homogeneous_evidence_set():
    v = _load()
    scope = v["machine_report_rule"]["check_result_scope"]
    assert scope["homogeneous_only"] is True
    assert "EVIDENCE_VERDICT" in scope["rule"]
    assert "CHECK_RUN_STATUS=COMPLETED" in scope["mixed_check_set_rule"]
    assert "do NOT emit CHECK_RESULT" in scope["mixed_check_set_rule"]


def test_the_local_chain_is_declared_mixed_and_forbids_check_result():
    v = _load()
    chain = v["machine_report_rule"]["local_chain_check_set"]
    assert chain["kind"] == "mixed"
    assert "CHECK_RESULT=<state>" in chain["forbidden_for_this_set"]
    assert "CHECK_RUN_STATUS=COMPLETED" in chain["emitted_lines"]
    assert "RUN_FAILURES=<n>" in chain["emitted_lines"]


def test_green_domains_cannot_be_aggregated_into_engineering_validity():
    v = _load()
    na = v["no_aggregation"]
    assert "logical AND" in na["rule"]
    assert na["counterexample_forbidden_conclusion"] == "ENGINEERING_VALIDITY=MATCH"
    assert len(na["counterexample_premises"]) == 3
    joined = " ".join(v["never_promoted"])
    assert "conjunction of different green domains" in joined
    assert "CHECK_RUN_STATUS=COMPLETED must not become CHECK_RESULT=MATCH" in joined
