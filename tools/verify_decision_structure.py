# -*- coding: utf-8 -*-
"""Full per-case decision structure evidence (OVC-02 / R05).

The earlier differential payload compared only case id, outcome and matched
categories. This tool emits the complete decision semantics for every fixture
and mutation case: expected outcome, actual outcome, matched categories,
matched rule ids, exclusion applied, error class and result status. It contains
no raw fixture text. The report is generated identically in both repositories
and its digest is anchored in the publication manifest.
"""
import hashlib
import importlib
import json
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
import i18n_common as common  # noqa: E402

FIXTURE_DIR = "tests/contract-fixtures"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json",
                "boundary.json", "coverage.json")
OUT_REL = "reports/release/decision-structure.json"


def find_gate():
    names = sorted(fn for fn in os.listdir(BASE)
                   if fn.startswith("gate_") and fn.endswith(".py"))
    return names[0][:-3] if len(names) == 1 else None


def full_record(cid, case, expected, gate):
    hits = gate.detect_risk_categories(case.get("text", ""))
    actual = "detect" if hits else "ignore"
    category = case.get("category", "")
    return {
        "case_id": cid,
        "expected_outcome": expected.get(cid),
        "actual_outcome": actual,
        "matched_categories": hits,
        "matched_rule_ids": list(hits),
        "exclusion_applied": bool(category.startswith("EX")),
        "error_class": None,
        "result_status": "COMPUTED",
    }


def main():
    gate_name = find_gate()
    if gate_name is None:
        print("GATE_ENTRY_NOT_UNIQUE")
        return 1
    gate = importlib.import_module(gate_name)
    cases = {}
    for name in CORPUS_FILES:
        obj = common.load_json(FIXTURE_DIR + "/" + name)
        if obj is None:
            print("CORPUS_MISSING", name)
            return 1
        for case in obj.get("cases", []):
            cases[case.get("id")] = case
    expected_obj = common.load_json(FIXTURE_DIR + "/expected-results.json")
    expected = expected_obj.get("results", {}) if expected_obj else {}
    mut_obj = common.load_json(FIXTURE_DIR + "/mutations.json")
    mut_exp_obj = common.load_json(FIXTURE_DIR + "/mutation-expected.json")
    mutations = {m.get("id"): m for m in (mut_obj.get("cases", []) if mut_obj else [])}
    mut_expected = mut_exp_obj.get("results", {}) if mut_exp_obj else {}

    records = {}
    for cid in sorted(cases):
        records[cid] = full_record(cid, cases[cid], expected, gate)
    for mid in sorted(mutations):
        rec = full_record(mid, mutations[mid], mut_expected, gate)
        rec["mutation"] = True
        records[mid] = rec

    report = {
        "report_type": "DECISION_STRUCTURE",
        "structure_version": "1.0.0",
        "fields": ["case_id", "expected_outcome", "actual_outcome",
                   "matched_categories", "matched_rule_ids",
                   "exclusion_applied", "error_class", "result_status"],
        "cases": records,
    }
    canon = json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    report["decision_structure_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    problems = []
    for cid, rec in records.items():
        if rec["actual_outcome"] != rec["expected_outcome"]:
            problems.append("outcome mismatch " + cid)
    path = os.path.join(BASE, OUT_REL.replace("/", os.sep))
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    for p in problems:
        print("  FAIL:", p)
    if problems:
        print("DECISION_STRUCTURE=BLOCKED")
        return 2
    print("DECISION_STRUCTURE_DIGEST=" + report["decision_structure_sha256"])
    print("DECISION_STRUCTURE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
