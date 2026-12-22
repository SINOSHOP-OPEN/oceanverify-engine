# -*- coding: utf-8 -*-
"""Shared contract conformance check (identical in every applying repository).

Behaviour coverage is decided by the locked fixture corpus and mutation corpus,
not by the gate's own declaration of which categories it implements. The check
requires:

  L1  fixture-set and mutation-set digests to match the fixture baseline lock;
  L2  every base and mutation case outcome to match its locked expectation;
  L3  the canonical result digests to match the anchors embedded below.

It writes two different artefacts:

  reports/release/conformance-payload.json       identical in every repository
  reports/release/execution-attestation.json     per repository, never identical

The payload never contains raw fixture text; the attestation never alters the
behaviour evidence. Exit 0 = conformant, 2 = blocked, 1 = could not run.
"""
import datetime
import hashlib
import importlib
import json
import os
import platform
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_DIR = "tests/contract-fixtures"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json",
                "boundary.json", "coverage.json", "expected-results.json")
CONTRACT_REL = "standards/public-risk-rule-contract.json"
FIXTURE_LOCK_REL = FIXTURE_DIR + "/fixture_baseline.lock.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
ATTEST_REL = "reports/release/execution-attestation.json"
REPO_BY_GATE = {
    "gate_public": "SINOSHOP-OPEN/oceanverify-engine",
    "gate_v22": "SINOSHOP-OPEN/oceanverify",
}

_RESULT_DIGEST_PIN = "c5eb807e7116cf1e96fada1a589d9300f5040333d7c947355d06848f865e8fdb"
_MUTATION_RESULT_DIGEST_PIN = "e09b604686602194bb05d2c1720676b6ebb3119476e25888a445e53787cc9591"
_PAYLOAD_DIGEST_PIN = "3dd83c692083f2c2db81c130573b94db25987ab3b76eaa38f29cd5ab1ffb8e71"

problems = []


def fail(msg):
    problems.append(msg)


def _no_dup_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key: " + str(key))
        out[key] = value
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


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canonical_digest(obj, excluded_keys=()):
    body = {k: v for k, v in obj.items() if k not in excluded_keys}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(canon.encode("utf-8"))


def corpus_digest():
    mapping = {}
    for name in CORPUS_FILES:
        rel = FIXTURE_DIR + "/" + name
        path = os.path.join(BASE, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            mapping[rel] = sha256_bytes(fh.read())
    return canonical_digest(mapping)


def find_gate():
    names = sorted(fn for fn in os.listdir(BASE)
                   if re.fullmatch(r"gate[_a-zA-Z0-9]*\.py", fn))
    if len(names) != 1:
        return None, names
    return names[0][:-3], names[0]


def write_json(rel, obj):
    path = os.path.join(BASE, rel.replace("/", os.sep))
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    text = json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def main():
    argv = sys.argv[1:]
    check_report = "--check-report" in argv
    generate = "--generate" in argv

    gate_name, gate_file = find_gate()
    if gate_name is None:
        print("GATE_ENTRY_NOT_UNIQUE", gate_file)
        return 1
    sys.path.insert(0, BASE)
    gate = importlib.import_module(gate_name)

    text = read_text(CONTRACT_REL)
    if text is None:
        print("CONTRACT_MISSING", CONTRACT_REL)
        return 1
    contract = load_json_strict(text)

    lock_text = read_text(FIXTURE_LOCK_REL)
    if lock_text is None:
        print("FIXTURE_LOCK_MISSING", FIXTURE_LOCK_REL)
        return 1
    fixture_lock = load_json_strict(lock_text)

    cases = {}
    for name in CORPUS_FILES[:-1]:
        group_text = read_text(FIXTURE_DIR + "/" + name)
        if group_text is None:
            print("CORPUS_MISSING", FIXTURE_DIR + "/" + name)
            return 1
        for case in load_json_strict(group_text).get("cases", []):
            cid = case.get("id")
            if cid in cases:
                fail("duplicate case id: " + str(cid))
            cases[cid] = case

    expected_text = read_text(FIXTURE_DIR + "/expected-results.json")
    mutation_text = read_text(FIXTURE_DIR + "/mutations.json")
    mutation_expected_text = read_text(FIXTURE_DIR + "/mutation-expected.json")
    if None in (expected_text, mutation_text, mutation_expected_text):
        print("CORPUS_FILES_INCOMPLETE")
        return 1
    expected = load_json_strict(expected_text).get("results", {})
    mutations = load_json_strict(mutation_text).get("cases", [])
    mutation_expected = load_json_strict(mutation_expected_text).get("results", {})

    if set(cases) != set(expected):
        fail("case id set mismatch: " + str(sorted(set(cases) ^ set(expected))))
    if {m.get("id") for m in mutations} != set(mutation_expected):
        fail("mutation id set mismatch")
    if len({m.get("id") for m in mutations}) != len(mutations):
        fail("duplicate mutation id")

    fixture_results = {}
    for cid in sorted(cases):
        hits = gate.detect_risk_categories(cases[cid].get("text", ""))
        outcome = "detect" if hits else "ignore"
        fixture_results[cid] = {"outcome": outcome, "categories": hits}
        want = expected.get(cid)
        if want is not None and outcome != want:
            fail("outcome mismatch %s: got %s want %s" % (cid, outcome, want))

    mutation_results = {}
    for mutation in sorted(mutations, key=lambda item: item.get("id", "")):
        mid = mutation.get("id")
        hits = gate.detect_risk_categories(mutation.get("text", ""))
        outcome = "detect" if hits else "ignore"
        mutation_results[mid] = {"outcome": outcome, "categories": hits}
        want = mutation_expected.get(mid)
        if want is not None and outcome != want:
            fail("mutation mismatch %s: got %s want %s" % (mid, outcome, want))

    outcomes = {cid: item["outcome"] for cid, item in fixture_results.items()}
    mutation_outcomes = {mid: item["outcome"] for mid, item in mutation_results.items()}
    digest = canonical_digest(outcomes)
    mutation_digest = canonical_digest(mutation_outcomes)
    print("RESULT_DIGEST=" + digest)
    print("MUTATION_RESULT_DIGEST=" + mutation_digest)
    if digest != _RESULT_DIGEST_PIN:
        fail("result digest mismatch: " + digest[:16] + " != " + _RESULT_DIGEST_PIN[:16])
    if mutation_digest != _MUTATION_RESULT_DIGEST_PIN:
        fail("mutation result digest mismatch")

    detect_cats = {cases[cid].get("category") for cid, item in fixture_results.items()
                   if item["outcome"] == "detect"}
    ignore_cats = {cases[cid].get("category") for cid, item in fixture_results.items()
                   if item["outcome"] == "ignore"}
    for rc in contract.get("rule_categories", []):
        if rc.get("id") not in detect_cats:
            fail("category without detecting case: " + str(rc.get("id")))
    for ex in contract.get("exclusions", []):
        if ex.get("id") not in ignore_cats:
            fail("exclusion without exempt case: " + str(ex.get("id")))

    fdigest = corpus_digest()
    if fdigest is None:
        print("CORPUS_INCOMPLETE")
        return 1
    if fixture_lock.get("fixture_set_sha256") != fdigest:
        fail("fixture lock digest mismatch")
    if fixture_lock.get("expected_results_sha256") != canonical_digest(expected):
        fail("fixture lock expected digest mismatch")
    if fixture_lock.get("mutation_expected_sha256") != canonical_digest(mutation_expected):
        fail("fixture lock mutation expected digest mismatch")
    if fixture_lock.get("contract_version") != contract.get("contract_version"):
        fail("fixture lock contract version mismatch")

    payload = {
        "report_type": "CONFORMANCE_PAYLOAD",
        "contract_id": contract.get("contract_id"),
        "contract_version": contract.get("contract_version"),
        "contract_sha256": canonical_digest(contract, ("canonical_sha256",)),
        "fixture_set_sha256": fdigest,
        "fixture_baseline_sha256": canonical_digest(fixture_lock, ("canonical_sha256", "release_commit")),
        "fixture_results": fixture_results,
        "mutation_results": mutation_results,
        "result_digest": digest,
        "mutation_result_digest": mutation_digest,
    }
    payload_digest = canonical_digest(payload)
    payload["conformance_payload_sha256"] = payload_digest
    print("PAYLOAD_DIGEST=" + payload_digest)
    if payload_digest != _PAYLOAD_DIGEST_PIN:
        fail("payload digest mismatch")

    payload_text = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if check_report or generate:
        ppath = os.path.join(BASE, PAYLOAD_REL.replace("/", os.sep))
        if check_report:
            if not os.path.isfile(ppath):
                fail("committed payload missing: " + PAYLOAD_REL)
            else:
                with open(ppath, encoding="utf-8") as fh:
                    if fh.read() != payload_text:
                        fail("committed payload out of date: " + PAYLOAD_REL)
        else:
            parent = os.path.dirname(ppath)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            with open(ppath, "w", encoding="utf-8") as fh:
                fh.write(payload_text)
            print("PAYLOAD_WRITTEN=" + PAYLOAD_REL)

        apath = os.path.join(BASE, ATTEST_REL.replace("/", os.sep))
        if check_report:
            if not os.path.isfile(apath):
                fail("committed attestation missing: " + ATTEST_REL)
            else:
                att = load_json_strict(open(apath, encoding="utf-8").read())
                if att.get("conformance_payload_sha256") != payload_digest:
                    fail("attestation payload digest mismatch")
        elif generate:
            attestation = {
                "report_type": "EXECUTION_ATTESTATION",
                "repository": os.environ.get("OWNER_REPO") or REPO_BY_GATE.get(gate_name, "UNKNOWN"),
                "source_commit": os.environ.get("SOURCE_COMMIT") or "UNKNOWN",
                "detector_version": contract.get("contract_version"),
                "execution_environment": {
                    "python": ".".join(platform.python_version().split(".")[:2]),
                    "platform": platform.system(),
                },
                "executed_at": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
                "conformance_payload_sha256": payload_digest,
            }
            write_json(ATTEST_REL, attestation)
            print("ATTESTATION_WRITTEN=" + ATTEST_REL)

    print("CASES=%d MUTATIONS=%d" % (len(cases), len(mutations)))
    if problems:
        for p in problems:
            print("  FAIL:", p)
        print("CONFORMANCE=BLOCKED")
        return 2
    print("CONFORMANCE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
