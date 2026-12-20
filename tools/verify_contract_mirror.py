# -*- coding: utf-8 -*-
"""Cross-repository mirror check for the shared public-risk rule contract.

Every path listed in the contract's source_anchor.mirrored_paths must be
byte-identical in every applying repository. This script reads the local copy
and compares it with the copy published by each counterpart repository on the
declared ref.

Exit 0 = every mirrored path is identical, exit 2 = at least one differs,
exit 1 = the check could not run (unknown own repository or unreachable
counterpart). An unreachable counterpart is never reported as identical.

Usage:
  python tools/verify_contract_mirror.py [--self OWNER/REPO]
The own repository is taken from --self, else from GITHUB_REPOSITORY.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT_REL = "standards/public-risk-rule-contract.json"
RAW = "https://raw.githubusercontent.com/%s/%s/%s"
API = "https://api.github.com/repos/%s/contents/%s?ref=%s"


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key: " + str(k))
        out[k] = v
    return out


def load_local_contract():
    path = os.path.join(BASE, CONTRACT_REL.replace("/", os.sep))
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark is not allowed")
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def read_local(rel):
    path = os.path.join(BASE, rel.replace("/", os.sep))
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return fh.read()


def fetch(url, headers, timeout=45):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _try(url, headers):
    """Return bytes, or None when the counterpart has no such path (HTTP 404)."""
    try:
        return fetch(url, headers)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def fetch_remote(repo, ref, rel):
    headers = {"User-Agent": "oceanverify-mirror-check"}
    errors = []
    for attempt in range(2):
        try:
            return _try(RAW % (repo, ref, rel), headers)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            errors.append("raw: " + str(exc))
            time.sleep(1 + attempt)
    api_headers = dict(headers)
    api_headers["Accept"] = "application/vnd.github.raw"
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        api_headers["Authorization"] = "Bearer " + token
    try:
        return _try(API % (repo, rel, ref), api_headers)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        errors.append("api: " + str(exc))
    raise RuntimeError("; ".join(errors[-2:]))


def main():
    own = None
    argv = sys.argv[1:]
    if "--self" in argv:
        idx = argv.index("--self")
        if idx + 1 < len(argv):
            own = argv[idx + 1]
    if not own:
        own = os.environ.get("GITHUB_REPOSITORY")
    if not own:
        print("SELF_REPOSITORY_UNKNOWN: pass --self OWNER/REPO or set GITHUB_REPOSITORY")
        return 1

    try:
        contract = load_local_contract()
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("CONTRACT_UNREADABLE", exc)
        return 1

    anchor = contract.get("source_anchor", {})
    org = str(anchor.get("origin_repository", "")).rsplit("/", 1)[0]
    ref = anchor.get("mirror_ref", "main")
    paths = anchor.get("mirrored_paths", [])
    repos = [org + "/" + name for name in contract.get("applies_to", []) if org]
    counterparts = [r for r in repos if r.lower() != own.lower()]
    if not counterparts:
        print("NO_COUNTERPART_REPOSITORY", repos)
        return 1

    mismatches = []
    unreachable = []
    for repo in counterparts:
        for rel in paths:
            local = read_local(rel)
            if local is None:
                mismatches.append(rel + ": local copy missing")
                continue
            try:
                remote = fetch_remote(repo, ref, rel)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                unreachable.append(repo + " " + rel + ": " + str(exc)[:120])
                continue
            if remote is None:
                mismatches.append(repo + " " + rel + ": counterpart copy missing")
                continue
            if remote != local:
                mismatches.append(repo + " " + rel + ": content differs")

    print("SELF=" + own)
    print("COUNTERPARTS=" + ",".join(counterparts))
    print("PATHS=%d" % len(paths))
    if unreachable:
        for u in unreachable:
            print("  UNREACHABLE:", u)
        print("MIRROR=INDETERMINATE")
        return 1
    if mismatches:
        for m in mismatches:
            print("  MISMATCH:", m)
        print("MIRROR=BLOCKED")
        return 2
    print("MIRROR=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
