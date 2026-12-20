# -*- coding: utf-8 -*-
"""Verification-tool integrity check (identical in every applying repository).

The check refuses to trust a tool that validates itself. Tool digests are
published in standards/verification-tool-manifest.json, the manifest digest and
the baseline-lock digest are anchored inside every gate source, and the local
baseline manifest is bound to the immutable baseline lock. A missing baseline
is BLOCKED; an unverifiable remote state is never reported as PASS.
"""
import hashlib
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST_REL = "standards/verification-tool-manifest.json"
BASELINE_REL = "standards/baseline/verification-tool-manifest.0.9.0.json"
BASELINE_LOCK_REL = "standards/contract-baseline.lock.json"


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


def gate_pins():
    names = sorted(fn for fn in os.listdir(BASE)
                   if re.fullmatch(r"gate[_a-zA-Z0-9]*\.py", fn))
    if len(names) != 1:
        return None, None, names
    text = open(os.path.join(BASE, names[0]), encoding="utf-8").read()
    m = re.search(r'_TOOL_MANIFEST_DIGEST_PIN\s*=\s*"([0-9a-f]{64})"', text)
    b = re.search(r'_BASELINE_LOCK_DIGEST_PIN\s*=\s*"([0-9a-f]{64})"', text)
    return (m.group(1) if m else None), (b.group(1) if b else None), names


def main():
    mpath = os.path.join(BASE, MANIFEST_REL.replace("/", os.sep))
    if not os.path.isfile(mpath):
        print("TOOL_MANIFEST_MISSING")
        return 1
    try:
        manifest = load(mpath)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("TOOL_MANIFEST_UNPARSEABLE", exc)
        return 2

    pin, baseline_pin, gates = gate_pins()
    if pin is None or baseline_pin is None:
        print("GATE_PIN_MISSING", gates)
        return 2
    md = digest({k: v for k, v in manifest.items()
                 if k not in ("canonical_sha256", "release_commit", "repositories")})
    if md != pin:
        print("TOOL_MANIFEST_PIN_MISMATCH", md[:16], "!=", pin[:16])
        return 2
    if manifest.get("canonical_sha256") != md:
        print("TOOL_MANIFEST_SELF_DIGEST_MISMATCH")
        return 2

    repo = os.environ.get("OWNER_REPO")
    entry = None
    if repo and repo in manifest.get("repositories", {}):
        entry = manifest["repositories"][repo]
    else:
        for candidate, value in manifest.get("repositories", {}).items():
            gate_rel = value.get("gate")
            if gate_rel and os.path.isfile(os.path.join(BASE, gate_rel.replace("/", os.sep))):
                repo, entry = candidate, value
                break
    if entry is None:
        print("REPOSITORY_NOT_REGISTERED")
        return 2

    problems = []
    gate_rel = entry.get("gate")
    if not gate_rel or not os.path.isfile(os.path.join(BASE, gate_rel.replace("/", os.sep))):
        problems.append("gate entry missing: " + str(gate_rel))
    elif sha(os.path.join(BASE, gate_rel.replace("/", os.sep))) != entry.get("gate_sha256"):
        problems.append("gate digest mismatch")
    for rel, want in manifest.get("tools", {}).items():
        path = os.path.join(BASE, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            problems.append("tool missing: " + rel)
        elif sha(path) != want:
            problems.append("tool digest mismatch: " + rel)

    bpath = os.path.join(BASE, BASELINE_REL.replace("/", os.sep))
    lpath = os.path.join(BASE, BASELINE_LOCK_REL.replace("/", os.sep))
    if not os.path.isfile(bpath):
        problems.append("baseline manifest missing")
    else:
        baseline = load(bpath)
        baseline_digest = digest({k: v for k, v in baseline.items()
                                  if k not in ("canonical_sha256", "release_commit", "repositories")})
        if baseline.get("canonical_sha256") != baseline_digest:
            problems.append("baseline manifest self digest mismatch")
        if not os.path.isfile(lpath):
            problems.append("baseline lock missing")
        else:
            lock = load(lpath)
            lock_digest = digest(lock, ("canonical_sha256", "release_commit"))
            if lock_digest != baseline_pin:
                problems.append("baseline lock pin mismatch")
            if lock.get("canonical_sha256") != lock_digest:
                problems.append("baseline lock self digest mismatch")
            commit = lock.get("trusted_baseline_commit")
            if not commit or not re.fullmatch(r"[0-9a-f]{40}", str(commit)):
                problems.append("trusted baseline commit must be a full 40-hex sha")
            if lock.get("baseline_tool_manifest_sha256") != baseline_digest:
                problems.append("baseline tool manifest digest mismatch")
        current_tools = dict(manifest.get("tools", {}))
        baseline_tools = dict(baseline.get("tools", {}))
        if current_tools != baseline_tools and \
                str(manifest.get("manifest_version")) <= str(baseline.get("manifest_version")):
            problems.append("tool change requires a manifest version bump")

    print("MANIFEST_DIGEST=" + md)
    print("BASELINE_LOCK_DIGEST=" + baseline_pin)
    if problems:
        print("ISSUES=%d" % len(problems))
        for p in problems:
            print("  FAIL:", p)
        print("TOOL_INTEGRITY=BLOCKED")
        return 2
    print("TOOL_INTEGRITY=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
