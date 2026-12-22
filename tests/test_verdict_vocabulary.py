"""OVC-11 round 29 (R29-02): PASS/MATCH vocabulary is kept distinct.

A test count, a CI platform status and a tool-local OK string are not project
evidence verdicts. The evidence verdict uses only MATCH / MISMATCH /
INDETERMINATE / BLOCKED. The published vocabulary records this rule and the
machine-report replacement for the forbidden ALL_CHECKS=PASS line.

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
    assert v["schema"] == "OV-VERDICT-VOCABULARY-1"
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
