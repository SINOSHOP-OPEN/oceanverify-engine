# -*- coding: utf-8 -*-
"""OVC-10 public publication bundle integrity check.

The bundle verifies a publication that was made outside the archive it
describes. It must therefore not be modifiable without a visible trace. This
check recomputes the digests of every file of the public publication bundle
and compares them with the digests published in
`verify/anchor-publication-manifest.json`.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only. A MATCH states that the files of the bundle
agree with the digests the bundle publishes. It says nothing about engineering
validity, physical safety, regulatory compliance and nothing about the
trustworthiness of the publisher.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
MANIFEST_REL = "verify/anchor-publication-manifest.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    mpath = BASE / MANIFEST_REL
    if not mpath.is_file():
        print("ANCHOR_PUBLICATION_MANIFEST_MISSING")
        return 3
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("ANCHOR_PUBLICATION_MANIFEST_UNPARSEABLE", type(exc).__name__)
        return 3

    entries = manifest.get("entry_points")
    if not isinstance(entries, dict) or not entries:
        print("ANCHOR_PUBLICATION_ENTRY_POINTS_MISSING")
        return 3

    problems = []
    for rel, want in sorted(entries.items()):
        path = BASE / rel
        if not path.is_file():
            problems.append("bundle file missing: " + rel)
            continue
        if _sha(path) != want:
            problems.append("bundle digest mismatch: " + rel)

    if problems:
        print("ANCHOR_PUBLICATION_INTEGRITY=MISMATCH")
        for problem in problems:
            print("  FAIL:", problem)
        return 2

    print("ANCHOR_PUBLICATION_INTEGRITY=MATCH")
    print("BUNDLE_FILES=%d" % len(entries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
