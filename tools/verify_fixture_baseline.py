# -*- coding: utf-8 -*-
"""Fixture baseline integrity check (identical in every applying repository).

Corpus, expected results, mutation set and mutation expectations are locked
separately. A change to expected results alone, or together with the corpus,
requires a fixture version bump and a new immutable history entry.
"""
import hashlib
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_DIR = "tests/contract-fixtures"
LOCK_REL = FIXTURE_DIR + "/fixture_baseline.lock.json"
CONTRACT_REL = "standards/public-risk-rule-contract.json"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json",
                "boundary.json", "coverage.json", "expected-results.json")


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key: " + key)
        out[key] = value
    return out


def load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark is not allowed")
    return json.loads(text, object_pairs_hook=_pairs)


def digest(obj, excluded=()):
    body = {k: v for k, v in obj.items() if k not in excluded}
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def version(text):
    parts = str(text).split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def main():
    lock_path = os.path.join(BASE, LOCK_REL.replace("/", os.sep))
    if not os.path.isfile(lock_path):
        print("FIXTURE_LOCK_MISSING")
        return 1
    lock = load(lock_path)
    problems = []

    if lock.get("canonical_sha256") != digest(lock, ("canonical_sha256", "release_commit")):
        problems.append("fixture lock self digest mismatch")

    mapping = {}
    for name in CORPUS_FILES:
        rel = FIXTURE_DIR + "/" + name
        path = os.path.join(BASE, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            problems.append("corpus file missing: " + rel)
            continue
        mapping[rel] = sha(path)
    if lock.get("fixture_set_sha256") != digest(mapping):
        problems.append("fixture set digest mismatch")

    exp_path = os.path.join(BASE, (FIXTURE_DIR + "/expected-results.json").replace("/", os.sep))
    if os.path.isfile(exp_path):
        exp = load(exp_path).get("results", {})
        if lock.get("expected_results_sha256") != digest(exp):
            problems.append("expected results digest mismatch")

    mut_path = os.path.join(BASE, (FIXTURE_DIR + "/mutations.json").replace("/", os.sep))
    if os.path.isfile(mut_path):
        mutation_corpus = load(mut_path)
        if lock.get("mutation_set_sha256") != digest({"mutations.json": digest(mutation_corpus)}):
            problems.append("mutation corpus digest mismatch")
    mexp_path = os.path.join(BASE, (FIXTURE_DIR + "/mutation-expected.json").replace("/", os.sep))
    if os.path.isfile(mexp_path):
        mexp = load(mexp_path).get("results", {})
        if lock.get("mutation_expected_sha256") != digest(mexp):
            problems.append("mutation expected digest mismatch")

    contract_path = os.path.join(BASE, CONTRACT_REL.replace("/", os.sep))
    if os.path.isfile(contract_path):
        contract = load(contract_path)
        if lock.get("contract_version") != contract.get("contract_version"):
            problems.append("fixture lock contract version mismatch")

    if not re.fullmatch(r"\d+\.\d+\.\d+", str(lock.get("fixture_version"))):
        problems.append("fixture version must be MAJOR.MINOR.PATCH")

    history = lock.get("history", [])
    if not history:
        problems.append("no published fixture history")
    for item in history:
        hdir = os.path.join(BASE, FIXTURE_DIR.replace("/", os.sep), "history", str(item))
        if not os.path.isdir(hdir):
            problems.append("history entry missing: " + str(item))
            continue
        hlock_path = os.path.join(hdir, "fixture_baseline.lock.json")
        if not os.path.isfile(hlock_path):
            problems.append("history lock missing: " + str(item))
            continue
        hlock = load(hlock_path)
        if hlock.get("fixture_version") != item:
            problems.append("history version mismatch: " + str(item))
        if hlock.get("canonical_sha256") != digest(hlock, ("canonical_sha256", "release_commit")):
            problems.append("history lock digest mismatch: " + str(item))
        hv, cv = version(hlock.get("fixture_version")), version(lock.get("fixture_version"))
        if hv and cv and cv <= hv:
            problems.append("fixture version must increase over history")

    print("FIXTURE_VERSION=" + str(lock.get("fixture_version")))
    if problems:
        print("ISSUES=%d" % len(problems))
        for p in problems:
            print("  FAIL:", p)
        print("FIXTURE_BASELINE=BLOCKED")
        return 2
    print("FIXTURE_BASELINE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
