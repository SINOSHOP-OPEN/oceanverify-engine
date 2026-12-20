# -*- coding: utf-8 -*-
"""Shared contract conformance check (identical in every applying repository).

Behaviour coverage is decided by the shared fixture corpus, not by the gate's
own declaration of which categories it implements. This script runs the local
gate detectors over the corpus and requires:

  1. the corpus case ids to match expected-results.json exactly;
  2. every case outcome to match the expected outcome;
  3. the result digest to match the anchor embedded below;
  4. every rule category declared by the contract to have at least one
     detecting case, and every exclusion to have at least one exempt case.

With --output it also writes the cross-repository differential report. The
report records contract version, contract digest, corpus digest, the detected
categories per case id and the result digest; it never records fixture text.

Exit 0 = conformant, exit 2 = not conformant, exit 1 = the check could not run.
No result is ever reported as conformant without executing the detectors.
"""
import importlib
import json
import os
import re
import sys
import hashlib

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_DIR = "tests/contract-fixtures"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json", "boundary.json")
CONTRACT_REL = "standards/public-risk-rule-contract.json"
REPORT_REL = "reports/contract_conformance.json"

# Anchor: sha256 of the canonical serialization of the id-to-outcome map.
# Any behaviour change must update this constant, so it is always a visible diff.
_RESULT_DIGEST_PIN = "6a73b0818947947e6feaab345b82a65ea92716027d6b1acee1fdbdbb0970e098"

problems = []


def fail(msg):
    problems.append(msg)


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key: " + str(k))
        out[k] = v
    return out


def load_json_strict(text):
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark is not allowed")
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def read_text(rel):
    path = os.path.join(BASE, rel.replace("/", os.sep))
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def canonical_digest(obj, excluded_keys=("canonical_sha256",)):
    body = {k: v for k, v in obj.items() if k not in excluded_keys}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def corpus_digest():
    mapping = {}
    for name in CORPUS_FILES + ("expected-results.json",):
        rel = FIXTURE_DIR + "/" + name
        path = os.path.join(BASE, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            mapping[rel] = hashlib.sha256(fh.read()).hexdigest()
    canon = json.dumps(mapping, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def find_gate():
    names = sorted(fn for fn in os.listdir(BASE)
                   if re.fullmatch(r"gate[_a-zA-Z0-9]*\.py", fn))
    if len(names) != 1:
        return None, names
    return names[0][:-3], names


def main():
    argv = sys.argv[1:]
    output = None
    check_report = "--check-report" in argv
    if "--output" in argv:
        idx = argv.index("--output")
        if idx + 1 < len(argv):
            output = argv[idx + 1]

    gate_name, gate_files = find_gate()
    if gate_name is None:
        print("GATE_ENTRY_NOT_UNIQUE", gate_files)
        return 1
    sys.path.insert(0, BASE)
    gate = importlib.import_module(gate_name)

    cases = {}
    for name in CORPUS_FILES:
        text = read_text(FIXTURE_DIR + "/" + name)
        if text is None:
            print("CORPUS_MISSING", FIXTURE_DIR + "/" + name)
            return 1
        group = load_json_strict(text)
        for case in group.get("cases", []):
            cid = case.get("id")
            if cid in cases:
                fail("duplicate case id: " + str(cid))
            cases[cid] = case

    expected_text = read_text(FIXTURE_DIR + "/expected-results.json")
    if expected_text is None:
        print("EXPECTED_RESULTS_MISSING")
        return 1
    expected = load_json_strict(expected_text).get("results", {})

    if set(cases) != set(expected):
        fail("case id set mismatch: " + str(sorted(set(cases) ^ set(expected))))

    outcomes = {}
    detector_results = {}
    for cid in sorted(cases):
        hits = gate.detect_risk_categories(cases[cid].get("text", ""))
        detector_results[cid] = hits
        outcomes[cid] = "detect" if hits else "ignore"
        want = expected.get(cid)
        if want is not None and outcomes[cid] != want:
            fail("outcome mismatch %s: got %s want %s" % (cid, outcomes[cid], want))

    canon = json.dumps(outcomes, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    print("RESULT_DIGEST=" + digest)
    if digest != _RESULT_DIGEST_PIN:
        fail("result digest mismatch: " + digest[:16] + " != " + _RESULT_DIGEST_PIN[:16])

    contract_text = read_text(CONTRACT_REL)
    if contract_text is None:
        print("CONTRACT_MISSING", CONTRACT_REL)
        return 1
    contract = load_json_strict(contract_text)
    detect_cats = {cases[c].get("category") for c in cases if outcomes.get(c) == "detect"}
    ignore_cats = {cases[c].get("category") for c in cases if outcomes.get(c) == "ignore"}
    for rc in contract.get("rule_categories", []):
        if rc.get("id") not in detect_cats:
            fail("category without detecting case: " + str(rc.get("id")))
    for ex in contract.get("exclusions", []):
        if ex.get("id") not in ignore_cats:
            fail("exclusion without exempt case: " + str(ex.get("id")))

    fixture_digest = corpus_digest()
    if fixture_digest is None:
        print("CORPUS_INCOMPLETE")
        return 1

    if output or check_report:
        report = {
            "report_type": "CONTRACT_CONFORMANCE",
            "contract_id": contract.get("contract_id"),
            "contract_version": contract.get("contract_version"),
            "contract_sha256": canonical_digest(contract),
            "fixture_set_sha256": fixture_digest,
            "result_digest": digest,
            "detector_results": detector_results,
        }
        payload = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        path = os.path.join(BASE, (output or REPORT_REL).replace("/", os.sep))
        if check_report:
            if not os.path.isfile(path):
                fail("committed report missing: " + (output or REPORT_REL))
            else:
                with open(path, encoding="utf-8") as fh:
                    if fh.read() != payload:
                        fail("committed report out of date: " + (output or REPORT_REL))
        if output:
            parent = os.path.dirname(path)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(payload)
            print("REPORT_WRITTEN=" + output)

    print("CASES=%d" % len(cases))
    if problems:
        for p in problems:
            print("  FAIL:", p)
        print("CONFORMANCE=BLOCKED")
        return 2
    print("CONFORMANCE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
