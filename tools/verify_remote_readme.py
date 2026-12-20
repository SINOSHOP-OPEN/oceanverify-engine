# -*- coding: utf-8 -*-
"""Remote publication check (L5).

Fetches the actually published README for each platform and compares it with
the locally generated file. Network error, missing file or unauthenticated
access is INDETERMINATE, never PASS. A reachable but different file is FAIL.
Set OV_EXPECT_REMOTE=0 for offline environments (reports INDETERMINATE).
"""
import hashlib
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

REMOTES = {
    "github": "https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify-engine/main/generated/github/README.md",
    "gitee": "https://gitee.com/SINOSHOP-OPEN/oceanverify/raw/main/generated/gitee/README.md",
}
LOCALS = {
    "github": "generated/github/README.md",
    "gitee": "generated/gitee/README.md",
}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "oceanverify-publication-check"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8")


def main():
    if os.environ.get("OV_EXPECT_REMOTE", "1") == "0":
        print("REMOTE_README=INDETERMINATE (offline by configuration)")
        return 1
    statuses = {}
    for pid, url in REMOTES.items():
        local = common.read(LOCALS[pid])
        if local is None:
            print("  INDETERMINATE: local generated file missing: " + LOCALS[pid])
            statuses[pid] = "INDETERMINATE"
            continue
        try:
            remote = fetch(url)
        except Exception as exc:
            print("  INDETERMINATE: " + pid + " remote unreachable: " + type(exc).__name__)
            statuses[pid] = "INDETERMINATE"
            continue
        lh = hashlib.sha256(local.encode("utf-8")).hexdigest()
        rh = hashlib.sha256(remote.encode("utf-8")).hexdigest()
        if lh != rh:
            print("  FAIL: " + pid + " remote README differs from generated")
            statuses[pid] = "MISMATCH"
        else:
            statuses[pid] = "MATCH"
    if any(s in ("MISMATCH", "INDETERMINATE") for s in statuses.values()):
        print("REMOTE_README=BLOCKED")
        return 2
    print("REMOTE_README=MATCH")
    return 0


if __name__ == "__main__":
    sys.exit(main())
