# -*- coding: utf-8 -*-
"""Deterministic mutation corpus generator (identical in every applying repository).

The generator never invents a risk sample: it reads the locked fixture corpus and
applies a fixed, ordered set of surface transformations. Expected outcomes are
computed by the local gate detector and then locked in mutation-expected.json.
Both repositories must produce byte-identical outputs.
"""
import hashlib
import importlib
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_DIR = "tests/contract-fixtures"
BASE_FILES = ("positive.json", "negative.json", "exclusions.json",
              "boundary.json", "coverage.json")
GENERATOR_VERSION = "1.0.0"
TRANSFORMS = ("ws", "nl", "case", "comment", "style", "script", "string", "order")


def _no_dup_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key: " + key)
        out[key] = value
    return out


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.read(), object_pairs_hook=_no_dup_pairs)


def canon(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(canon(obj).encode("utf-8")).hexdigest()


def transform(kind, text):
    if kind == "ws":
        return re.sub(r" +", "  ", text)
    if kind == "nl":
        return "\n" + text + "\n"
    if kind == "case":
        return "".join(ch.upper() if ch.islower() else ch.lower() if ch.isupper() else ch
                       for ch in text)
    if kind == "comment":
        return "// " + text
    if kind == "style":
        return "<style>.a { margin: 0 }</style>\n" + text
    if kind == "script":
        return "<script>var i = 0;</script>\n" + text
    if kind == "string":
        return '"' + text.replace('"', "'") + '"'
    if kind == "order":
        return " ".join(reversed(text.split()))
    raise ValueError("unknown transform: " + kind)


def find_gate():
    names = sorted(fn for fn in os.listdir(BASE)
                   if re.fullmatch(r"gate[_a-zA-Z0-9]*\.py", fn))
    if len(names) != 1:
        raise RuntimeError("gate entry is not unique: " + repr(names))
    return names[0][:-3]


def main():
    sys.path.insert(0, BASE)
    gate = importlib.import_module(find_gate())
    cases = {}
    for name in BASE_FILES:
        path = os.path.join(BASE, FIXTURE_DIR.replace("/", os.sep), name)
        for case in load(path).get("cases", []):
            cases[case["id"]] = case

    mutations = []
    expected = {}
    for cid in sorted(cases):
        text = cases[cid].get("text", "")
        for kind in TRANSFORMS:
            mid = cid + "-" + kind
            mutated = transform(kind, text)
            hits = gate.detect_risk_categories(mutated)
            mutations.append({
                "id": mid,
                "source": cid,
                "transform": kind,
                "category": cases[cid].get("category"),
                "text": mutated,
            })
            expected[mid] = "detect" if hits else "ignore"

    corpus = {"schema_version": "1.0", "generator_version": GENERATOR_VERSION,
              "transforms": list(TRANSFORMS), "cases": mutations}
    exp = {"schema_version": "1.0", "generator_version": GENERATOR_VERSION,
           "note": "Locked expected outcome of each mutation; never derived at check time.",
           "results": expected}
    out_dir = os.path.join(BASE, FIXTURE_DIR.replace("/", os.sep))
    for name, obj in (("mutations.json", corpus), ("mutation-expected.json", exp)):
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n")

    print("MUTATIONS=%d" % len(mutations))
    print("MUTATION_SETSHA256=%s" % digest({"mutations.json": digest(corpus)}))
    print("MUTATION_EXPECTEDSHA256=%s" % digest(exp["results"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
