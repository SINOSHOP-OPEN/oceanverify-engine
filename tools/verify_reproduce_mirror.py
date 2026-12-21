# -*- coding: utf-8 -*-
"""Cross-repository mirror check for the third-party reproduction bundle (OVC-08).

The public reproduction bundle is byte-identical in both applying
repositories, so a verifier can take it from either one. This check compares
the local bundle against the counterpart repository. An unreachable
counterpart is INDETERMINATE, never PASS.

Usage: python tools/verify_reproduce_mirror.py [--self OWNER/REPO]
"""
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

MANIFEST_REL = "verify/reproduce-manifest.json"
RAW = "https://raw.githubusercontent.com/%s/%s/main/%s"
REPOS = ["SINOSHOP-OPEN/oceanverify", "SINOSHOP-OPEN/oceanverify-engine"]
USER_AGENT = "oceanverify-reproduce-mirror"


def fetch(repo, rel):
    owner, name = repo.split("/", 1)
    url = RAW % (owner, name, rel)
    token = os.environ.get("GITHUB_TOKEN")
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def main():
    argv = sys.argv[1:]
    own = None
    if "--self" in argv:
        idx = argv.index("--self")
        if idx + 1 < len(argv):
            own = argv[idx + 1]
    own = own or os.environ.get("GITHUB_REPOSITORY")
    if not own:
        print("SELF_REPOSITORY_UNKNOWN")
        return 1
    local = common.load_json(MANIFEST_REL)
    if local is None:
        print("LOCAL_REPRODUCE_MANIFEST_MISSING")
        return 2
    entries = local.get("entry_points")
    if not isinstance(entries, dict) or not entries:
        print("LOCAL_ENTRY_POINTS_MISSING")
        return 2

    problems = []
    for repo in REPOS:
        if repo == own:
            continue
        try:
            remote_raw = fetch(repo, MANIFEST_REL)
        except urllib.error.HTTPError as exc:
            print("MIRROR=INDETERMINATE")
            print("COUNTERPART_UNREACHABLE:%s:HTTP_%d" % (repo, exc.code))
            return 3
        except Exception as exc:  # noqa: BLE001
            print("MIRROR=INDETERMINATE")
            print("COUNTERPART_UNREACHABLE:%s:%s" % (repo, type(exc).__name__))
            return 3
        try:
            remote = json.loads(remote_raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            print("MIRROR=INDETERMINATE")
            print("COUNTERPART_MANIFEST_UNPARSEABLE:%s:%s" % (repo, type(exc).__name__))
            return 3
        remote_entries = remote.get("entry_points")
        if not isinstance(remote_entries, dict):
            print("MIRROR=INDETERMINATE")
            print("COUNTERPART_ENTRY_POINTS_MISSING:%s" % repo)
            return 3
        for rel in sorted(entries):
            want = entries[rel]
            got = remote_entries.get(rel)
            if got is None:
                problems.append("counterpart bundle file absent: %s" % rel)
                continue
            if got != want:
                problems.append("counterpart bundle digest mismatch: %s" % rel)
                continue
            try:
                data = fetch(repo, rel)
            except Exception as exc:  # noqa: BLE001
                problems.append("counterpart file unreachable: %s (%s)"
                                % (rel, type(exc).__name__))
                continue
            actual = hashlib.sha256(data).hexdigest()
            if actual != want:
                problems.append("counterpart file content mismatch: %s" % rel)

    if problems:
        print("MIRROR=BLOCKED")
        for p in problems:
            print("  FAIL:", p)
        return 2
    print("MIRROR=OK")
    print("BUNDLE_FILES=%d" % len(entries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
