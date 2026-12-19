"""V1.2.7 unified evidence manifest (P2).

Links results of the six public method modules by module id, record id and
record digest plus source commit. It stores no private content and duplicates
no module payloads; review status always starts at NOT_REVIEWED.
"""
from __future__ import annotations

import re

from .replay.contract import find_private_fields

SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MODULE_IDS = {
    "OVE-13": "REPLAY",
    "OVE-17": "SIGNATURE",
    "OVE-14": "UNCERTAINTY",
    "OVE-15": "CONVERGENCE",
    "OVE-16": "CROSS_VALIDATION",
    "OVE-18": "DASHBOARD",
}
ENTRY_FIELDS = (
    "module_id",
    "record_id",
    "record_digest",
    "source_commit",
    "review_status",
)
MANIFEST_FIELDS = ("schema_version", "engine_version", "entries", "review_status")


class ManifestError(ValueError):
    """Raised when an evidence manifest violates its contract."""


def validate_evidence_manifest(manifest: dict) -> None:
    if not isinstance(manifest, dict):
        raise ManifestError("evidence manifest must be an object")
    if find_private_fields(manifest):
        raise ManifestError("evidence manifest contains private fields")
    missing = [k for k in MANIFEST_FIELDS if k not in manifest]
    if missing:
        raise ManifestError("evidence manifest missing keys: " + ", ".join(missing))
    extra = sorted(set(manifest) - set(MANIFEST_FIELDS))
    if extra:
        raise ManifestError("evidence manifest has unsupported keys: " + ", ".join(extra))
    if manifest["schema_version"] != "1.0":
        raise ManifestError("unsupported manifest schema_version")
    if not isinstance(manifest["engine_version"], str) or not manifest["engine_version"].strip():
        raise ManifestError("engine_version must be a non-empty string")
    if manifest["review_status"] != "NOT_REVIEWED":
        raise ManifestError("manifest review_status must be NOT_REVIEWED")
    entries = manifest["entries"]
    if not isinstance(entries, list) or not entries:
        raise ManifestError("entries must be a non-empty list")
    seen_ids = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != set(ENTRY_FIELDS):
            raise ManifestError("each entry requires exactly " + ", ".join(ENTRY_FIELDS))
        if entry["module_id"] not in MODULE_IDS:
            raise ManifestError("unknown module_id: " + str(entry["module_id"]))
        record_id = entry["record_id"]
        if not isinstance(record_id, str) or not SAFE_RE.match(record_id):
            raise ManifestError("record_id must be a safe public id")
        if record_id in seen_ids:
            raise ManifestError("duplicate record_id: " + record_id)
        seen_ids.add(record_id)
        if not isinstance(entry["record_digest"], str) or not HEX64.match(entry["record_digest"]):
            raise ManifestError("record_digest must be a 64-hex digest")
        if not isinstance(entry["source_commit"], str) or not SAFE_RE.match(entry["source_commit"]):
            raise ManifestError("source_commit must be a safe public reference")
        if entry["review_status"] != "NOT_REVIEWED":
            raise ManifestError("entry review_status must be NOT_REVIEWED")


def create_evidence_manifest(engine_version: str, entries: list) -> dict:
    manifest = {
        "schema_version": "1.0",
        "engine_version": engine_version,
        "entries": [dict(entry) for entry in entries] if isinstance(entries, list) else entries,
        "review_status": "NOT_REVIEWED",
    }
    validate_evidence_manifest(manifest)
    return manifest
