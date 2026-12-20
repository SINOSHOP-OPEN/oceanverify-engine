# -*- coding: utf-8 -*-
"""Three-layer conformance comparison (identical in every applying repository).

L1 compares corpus identity, L2 compares every per-case outcome and detected
category, L3 compares canonical digests. A final digest alone is never treated
as sufficient evidence. With --peer the local payload is compared with a payload
published by the other repository; the attestation is deliberately excluded.
"""
import hashlib
import json
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL = "reports/release/conformance-payload.json"
_PAYLOAD_DIGEST_PIN = "e9f03fca4345ae236134b38b6d105e0e52cda787e9f988ac83764b440fa6da29"
EXPECTED_FIELDS = ("contract_version", "contract_sha256", "fixture_set_sha256",
                   "fixture_baseline_sha256", "result_digest",
                   "mutation_result_digest", "conformance_payload_sha256")


def canonical_digest(obj):
    body = {k: v for k, v in obj.items() if k != "conformance_payload_sha256"}
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.read())


def compare(a, b):
    problems = []
    for field in EXPECTED_FIELDS:
        if a.get(field) != b.get(field):
            problems.append("L1/L3 field %s differs" % field)
    for layer in ("fixture_results", "mutation_results"):
        left, right = a.get(layer, {}), b.get(layer, {})
        if set(left) != set(right):
            problems.append("L2 id set differs in " + layer)
            continue
        for cid in sorted(left):
            if left[cid] != right[cid]:
                problems.append("L2 %s/%s differs" % (layer, cid))
    if a.get("conformance_payload_sha256") != canonical_digest(a):
        problems.append("L3 local payload self digest mismatch")
    if b.get("conformance_payload_sha256") != canonical_digest(b):
        problems.append("L3 peer payload self digest mismatch")
    return problems


def main():
    argv = sys.argv[1:]
    peer = None
    if "--peer" in argv:
        idx = argv.index("--peer")
        if idx + 1 >= len(argv):
            print("PEER_PATH_MISSING")
            return 1
        peer = argv[idx + 1]

    local_path = os.path.join(BASE, LOCAL.replace("/", os.sep))
    if not os.path.isfile(local_path):
        print("LOCAL_PAYLOAD_MISSING", LOCAL)
        return 1
    local = load(local_path)
    if local.get("report_type") != "CONFORMANCE_PAYLOAD":
        print("LOCAL_PAYLOAD_TYPE_INVALID")
        return 1
    if local.get("conformance_payload_sha256") != _PAYLOAD_DIGEST_PIN:
        print("LOCAL_PAYLOAD_ANCHOR_MISMATCH")
        print("CONFORMANCE_COMPARE=BLOCKED")
        return 2

    problems = []
    if peer:
        if not os.path.isfile(peer):
            print("PEER_PAYLOAD_MISSING", peer)
            return 1
        peer_obj = load(peer)
        if peer_obj.get("report_type") != "CONFORMANCE_PAYLOAD":
            print("PEER_PAYLOAD_TYPE_INVALID")
            return 1
        problems.extend(compare(local, peer_obj))
    else:
        if canonical_digest(local) != _PAYLOAD_DIGEST_PIN:
            problems.append("L3 local payload anchor mismatch")

    if problems:
        print("COMPARE_ISSUES=%d" % len(problems))
        for p in problems[:20]:
            print("  FAIL:", p)
        print("CONFORMANCE_COMPARE=MISMATCH")
        return 2
    print("CONFORMANCE_COMPARE=MATCH")
    return 0


if __name__ == "__main__":
    sys.exit(main())
