# -*- coding: utf-8 -*-
"""OVC-11 round 27 (R27-01): refresh the per-field evidence source map.

The binding record names, for every digest field, the raw evidence file the
digest is read from and that file's byte SHA-256. This tool recomputes those
digests from the files on disk after a release rebuild and writes them back.

It is deliberately a one-way dependency:

  * the binding record is NOT part of the published-file list, so changing it
    cannot change the publication manifest or the release anchor;
  * the evidence files it points at are fixed before this tool runs.

This tool uses only the Python standard library, reads no credentials and
makes no network request. It never invents a witness and never raises the
binding status; the status stays undecided until an external witness of the
current release anchor exists.

  python tools/refresh_anchor_binding_sources.py
  python tools/refresh_anchor_binding_sources.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
BINDING_REL = "reports/release/anchor-binding.json"
RELEASE_ANCHOR_REL = "reports/release/release-anchor.json"

# field -> (raw evidence file, the field read inside that evidence file, how it is read)
SOURCE_MAP = {
    "current_release_anchor_sha256": (
        "reports/release/release-anchor.json", "anchor_sha256",
        "Raw-byte SHA-256 of the release anchor record; the field value is read from anchor_sha256.",
    ),
    "witnessed_anchor_sha256": (
        "reports/release/anchor-publication.json", "anchor.sha256",
        "Re-parse the Rekor entry and publisher signature record and read anchor.sha256.",
    ),
    "timestamped_object_sha256": (
        "reports/release/anchor-publication/timestamp-proof.json", "imprint",
        "Verify the RFC 3161 token message imprint recorded as imprint.",
    ),
    "preserved_anchor_sha256": (
        "reports/release/preservation-mirrors.json", "subject.sha256",
        "Read the mirror snapshot as raw bytes and record subject.sha256.",
    ),
}
DERIVED_FIELD = "anchor_binding_status"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, obj: dict) -> None:
    rendered = json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    path.write_bytes(rendered.encode("utf-8"))


def evidence_sources(base: Path) -> dict:
    """Build the source map from the evidence files as they exist now."""
    result = {}
    for name, (rel, field, method) in SOURCE_MAP.items():
        path = base / rel
        result[name] = {
            "evidence_file": rel,
            "evidence_source_sha256": _sha256(path),
            "field_in_evidence": field,
            "read_method": method,
        }
    result[DERIVED_FIELD] = {
        "evidence_file": None,
        "evidence_source_sha256": None,
        "field_in_evidence": None,
        "read_method": (
            "Derived from the four digest fields and the binding claim by "
            "tools/verify_anchor_binding.py. It is not read from any single "
            "evidence file and is never decided by a declared field."),
    }
    return result


def current_release_digest(base: Path) -> str:
    return str((_load(base / RELEASE_ANCHOR_REL)).get("anchor_sha256") or "")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="repository base directory")
    parser.add_argument("--check", action="store_true",
                        help="only report whether the source map is current")
    args = parser.parse_args()

    base = Path(args.base).resolve() if args.base else BASE
    binding_path = base / BINDING_REL
    binding = _load(binding_path)
    wanted = evidence_sources(base)
    release_digest = current_release_digest(base)

    problems = []
    have = binding.get("evidence_sources") or {}
    for name, entry in wanted.items():
        if have.get(name) != entry:
            problems.append("SOURCE_MAP_STALE:" + name)
    declared_current = str((binding.get("binding_fields") or {}).get(
        "current_release_anchor_sha256") or "")
    if declared_current != release_digest:
        problems.append("CURRENT_RELEASE_ANCHOR_STALE")
    # R28-02: a refreshed currency map must never be presented as an
    # authenticity verdict. The declared field must stay NOT_JUDGED.
    if str(binding.get("source_map_authenticity") or "") != "NOT_JUDGED":
        problems.append("SOURCE_MAP_AUTHENTICITY_OVERCLAIMED")

    if args.check:
        for problem in problems:
            print(problem)
        print("SOURCE_MAP_STATUS=%s" % ("STALE" if problems else "CURRENT"))
        print("SOURCE_MAP_AUTHENTICITY=NOT_JUDGED")
        return 2 if problems else 0

    if problems:
        binding["evidence_sources"] = wanted
        # Currency is refreshed; authenticity is never raised by this tool.
        binding["source_map_status"] = "CURRENT"
        binding["source_map_authenticity"] = "NOT_JUDGED"
        fields = binding.setdefault("binding_fields", {})
        fields["current_release_anchor_sha256"] = release_digest
        objects = binding.setdefault("objects", {})
        ria = objects.setdefault("release_integrity_anchor", {})
        ria["anchor_sha256"] = release_digest
        _write(binding_path, binding)
        print("SOURCE_MAP_REFRESHED")
    else:
        print("SOURCE_MAP_ALREADY_CURRENT")
    for name, entry in wanted.items():
        digest = entry["evidence_source_sha256"] or "(derived)"
        print("  %-34s %s" % (name, digest))
    print("  %-34s %s" % ("current_release_anchor_sha256", release_digest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
