# -*- coding: utf-8 -*-
"""Cross-repository mirror check for the external release anchor (R06).

The anchor is byte-identical in both applying repositories. A single repository
cannot rewrite its own anchor and manifest together and still match the
counterpart. An unreachable counterpart is INDETERMINATE, never PASS.

Usage: python tools/verify_anchor_mirror.py [--self OWNER/REPO]
"""
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

ANCHOR_REL = "reports/release/release-anchor.json"
RAW = "https://raw.githubusercontent.com/%s/%s/main/%s"
REPOS = ["SINOSHOP-OPEN/oceanverify", "SINOSHOP-OPEN/oceanverify-engine"]


def fetch(repo, rel):
    owner, name = repo.split("/", 1)
    url = RAW % (owner, name, rel)
    token = os.environ.get("GITHUB_TOKEN")
    headers = {"User-Agent": "oceanverify-anchor-mirror"}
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
    local = common.read(ANCHOR_REL)
    if local is None:
        print("LOCAL_ANCHOR_MISSING")
        return 2
    problems = []
    unreachable = []
    for repo in REPOS:
        if repo.lower() == own.lower():
            continue
        try:
            remote = fetch(repo, ANCHOR_REL).decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            unreachable.append(repo + ": " + type(exc).__name__)
            continue
        # GitHub raw may normalize LF to CRLF; compare canonical content.
        norm = lambda x: x.replace("\r\n", "\n").strip()
        if norm(remote) != norm(local):
            problems.append(repo + ": anchor differs")
    for p in problems:
        print("  FAIL:", p)
    for u in unreachable:
        print("  UNREACHABLE:", u)
    if problems:
        print("ANCHOR_MIRROR=BLOCKED")
        return 2
    if unreachable:
        print("ANCHOR_MIRROR=INDETERMINATE")
        return 1
    print("ANCHOR_MIRROR=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
