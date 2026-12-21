# -*- coding: utf-8 -*-
"""OVC-08 third-party reproduction entry point integrity check.

The reproduce tool verifies other people's archives. It must therefore not be
modifiable without a visible trace. This check recomputes the digests of every
file in the public reproduction bundle and compares them with the digests
published in `verify/reproduce-manifest.json`.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
MANIFEST_REL = "verify/reproduce-manifest.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    mpath = BASE / MANIFEST_REL
    if not mpath.is_file():
        print("REPRODUCE_MANIFEST_MISSING")
        return 3
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print("REPRODUCE_MANIFEST_UNPARSEABLE", type(exc).__name__)
        return 3

    entries = manifest.get("entry_points")
    if not isinstance(entries, dict) or not entries:
        print("REPRODUCE_ENTRY_POINTS_MISSING")
        return 3

    problems = []
    for rel, want in sorted(entries.items()):
        path = BASE / rel
        if not path.is_file():
            problems.append("bundle file missing: " + rel)
            continue
        actual = _sha(path)
        if actual != want:
            problems.append("bundle digest mismatch: " + rel)

    if problems:
        print("REPRODUCE_INTEGRITY=BLOCKED")
        for p in problems:
            print("  FAIL:", p)
        return 3

    print("REPRODUCE_INTEGRITY=MATCH")
    print("BUNDLE_FILES=%d" % len(entries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
