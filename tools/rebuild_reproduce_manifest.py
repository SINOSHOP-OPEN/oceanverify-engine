# -*- coding: utf-8 -*-
"""Rebuild verify/reproduce-manifest.json from the current bundle.

The public reproduction bundle is published with its digests, so a bundle
change and its published digests must move together. Recomputing the whole
file avoids the failure mode of updating only the entries that were noticed:
a stale digest in any other entry is a mismatch, and the bundle check would
report it.

Usage: python tools/rebuild_reproduce_manifest.py [--check]
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
MANIFEST_REL = "verify/reproduce-manifest.json"

ENTRY_POINTS = (
    "verify/reproduce.py",
    "verify/anchor.schema.json",
    "verify/tree-manifest.schema.json",
    "verify/REPRODUCE.md",
)


def sha(rel: str) -> str:
    return hashlib.sha256((BASE / rel).read_bytes()).hexdigest()


def build() -> dict:
    current = json.loads((BASE / MANIFEST_REL).read_text(encoding="utf-8"))
    manifest = dict(current)
    manifest["entry_points"] = {rel: sha(rel) for rel in ENTRY_POINTS}
    return manifest


def main() -> int:
    check = "--check" in sys.argv[1:]
    manifest = build()
    rendered = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    path = BASE / MANIFEST_REL
    if check:
        current = path.read_text(encoding="utf-8")
        if current != rendered:
            print("REPRODUCE_MANIFEST=STALE")
            return 2
        print("REPRODUCE_MANIFEST=OK")
        print("BUNDLE_FILES=%d" % len(manifest["entry_points"]))
        return 0
    path.write_text(rendered, encoding="utf-8")
    print("REPRODUCE_MANIFEST_WRITTEN=" + MANIFEST_REL)
    for rel, digest in sorted(manifest["entry_points"].items()):
        print("  %s %s" % (digest[:16], rel))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
