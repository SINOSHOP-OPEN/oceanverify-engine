# -*- coding: utf-8 -*-
"""Rebuild verify/anchor-publication-manifest.json from the current files.

The public publication check is distributed as a bundle: the entry point, the
primitives it needs, the schema of the publication record, the record itself
and the published public key of the publisher. A bundle change and its
published digests must move together, otherwise a verifier who takes the
bundle cannot tell a changed file from an unchanged one. This tool recomputes
the whole file, so a digest of a file nobody noticed cannot stay stale.

Usage: python tools/rebuild_anchor_publication_manifest.py [--check]
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
MANIFEST_REL = "verify/anchor-publication-manifest.json"

# The bundle a third party takes. The publisher private key is not in it and
# never is: the bundle verifies a publication, it does not make one.
BUNDLE_FILES = (
    "verify/anchor_publication.py",
    "verify/transparency_log.py",
    "verify/anchor-publication.schema.json",
    "verify/ANCHOR_PUBLICATION.md",
    "reports/release/anchor-publication.json",
    "reports/release/anchor-publisher-public.pem",
)


def sha(rel: str) -> str:
    return hashlib.sha256((BASE / rel).read_bytes()).hexdigest()


def build() -> dict:
    current = json.loads((BASE / MANIFEST_REL).read_text(encoding="utf-8"))
    manifest = dict(current)
    manifest["entry_points"] = {rel: sha(rel) for rel in BUNDLE_FILES}
    return manifest


def main() -> int:
    check = "--check" in sys.argv[1:]
    manifest = build()
    rendered = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    path = BASE / MANIFEST_REL
    if check:
        if path.read_text(encoding="utf-8") != rendered:
            print("ANCHOR_PUBLICATION_MANIFEST=STALE")
            return 2
        print("ANCHOR_PUBLICATION_MANIFEST=OK")
        print("BUNDLE_FILES=%d" % len(manifest["entry_points"]))
        return 0
    path.write_text(rendered, encoding="utf-8")
    print("ANCHOR_PUBLICATION_MANIFEST_WRITTEN=" + MANIFEST_REL)
    for rel, digest in sorted(manifest["entry_points"].items()):
        print("  %s %s" % (digest[:16], rel))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
