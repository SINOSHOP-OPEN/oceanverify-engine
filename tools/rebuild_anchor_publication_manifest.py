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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from atomic_write import atomic_write_bytes  # noqa: E402 - R28-03 atomic replace

BASE = Path(__file__).resolve().parent.parent
MANIFEST_REL = "verify/anchor-publication-manifest.json"

# The bundle a third party takes. The publisher private key is not in it and
# never is: the bundle verifies a publication, it does not make one.
#
# Since OVC-11 the bundle carries the whole evidence of a publication and not
# only a pointer to it: the offline proof bundle of the anchor, the registry
# of the keys of the publisher and the monitoring record of the transparency
# log. The bytes of the anchor stay outside it, because the anchor describes
# the archive that holds it.
BUNDLE_FILES = (
    "verify/anchor_publication.py",
    "verify/anchor_bundle.py",
    "verify/bundle_schema.py",
    "verify/transparency_log.py",
    "verify/anchor-publication.schema.json",
    "verify/anchor-bundle.schema.json",
    "verify/ANCHOR_PUBLICATION.md",
    "verify/PUBLISHER_KEY_POLICY.md",
    "reports/release/anchor-publication.json",
    "reports/release/anchor-publisher-public.pem",
    "reports/release/anchor-publication/anchor-digest.json",
    "reports/release/anchor-publication/bundle-manifest.json",
    "reports/release/anchor-publication/checkpoint-public-key",
    "reports/release/anchor-publication/checkpoint.txt",
    "reports/release/anchor-publication/consistency-proof.json",
    "reports/release/anchor-publication/inclusion-proof.json",
    "reports/release/anchor-publication/publisher-certificate.pem",
    "reports/release/anchor-publication/publisher-key-timestamp.json",
    "reports/release/anchor-publication/publisher-signature",
    "reports/release/anchor-publication/published-tree-head.json",
    "reports/release/anchor-publication/rekor-entry.json",
    "reports/release/anchor-publication/timestamp-authority-certificate.pem",
    "reports/release/anchor-publication/timestamp-authority-root.pem",
    "reports/release/anchor-publication/timestamp-proof.json",
    "reports/release/publisher-key-registry.json",
    "reports/release/transparency-monitoring.json",
    "reports/release/trust-roots.json",
    "reports/release/trust-root-bootstrap.json",
    "reports/release/preservation-mirrors.json",
    "verify/rfc6962-reference-vectors.json",
    "verify/external-reference/provenance.json",
    "verify/external-reference/reference-vectors.json",
    "verify/TRUST_ROOT_BOOTSTRAP.md",
    "verify/ZENODO_PUBLICATION.md",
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
        if path.read_bytes().decode("utf-8") != rendered:
            print("ANCHOR_PUBLICATION_MANIFEST=STALE")
            return 2
        print("ANCHOR_PUBLICATION_MANIFEST=OK")
        print("BUNDLE_FILES=%d" % len(manifest["entry_points"]))
        return 0
    # Write bytes so that the digest of this public file does not depend on
    # which platform built it. A text mode write would give it the line
    # endings of the machine that wrote it. R28-03: atomic replacement.
    atomic_write_bytes(path, rendered.encode("utf-8"))
    print("ANCHOR_PUBLICATION_MANIFEST_WRITTEN=" + MANIFEST_REL)
    for rel, digest in sorted(manifest["entry_points"].items()):
        print("  %s %s" % (digest[:16], rel))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
