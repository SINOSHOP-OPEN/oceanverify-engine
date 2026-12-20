"""Evidence manifest with trust-root fields (V1.2.9).

Links results of the six public method modules by module id, record id and
record digest plus source commit. The manifest additionally records its
declared trust root: source repository, full source commit SHA and the trust
policy version it was assembled under. It stores no private content and
duplicates no module payloads; review status always starts at NOT_REVIEWED.

A manifest is a declaration by its publisher. The trust-root fields let an
independent verifier compare the declared source against the commit it
actually audited; they do not by themselves prove who published the manifest.
"""
from __future__ import annotations

import re

from .replay.contract import find_private_fields

SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT40 = re.compile(r"^[0-9a-f]{40}$")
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
MANIFEST_SCHEMA_VERSION = "1.1"
MANIFEST_FIELDS = (
    "schema_version",
    "engine_version",
    "source_repository",
    "source_commit",
    "trust_policy_version",
    "entries",
    "review_status",
)
TRUST_POLICY_VERSION = "1.0"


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
    if manifest["schema_version"] != MANIFEST_SCHEMA_VERSION:
        raise ManifestError("unsupported manifest schema_version (requires "
                            + MANIFEST_SCHEMA_VERSION + ")")
    if not isinstance(manifest["engine_version"], str) or not manifest["engine_version"].strip():
        raise ManifestError("engine_version must be a non-empty string")
    repo = manifest["source_repository"]
    if not isinstance(repo, str) or not SAFE_RE.match(repo):
        raise ManifestError("source_repository must be a safe public repository reference")
    commit = manifest["source_commit"]
    if not isinstance(commit, str) or not COMMIT40.match(commit):
        raise ManifestError("source_commit must be a full 40-hex commit SHA")
    if manifest["trust_policy_version"] != TRUST_POLICY_VERSION:
        raise ManifestError("trust_policy_version must be " + TRUST_POLICY_VERSION)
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
        if not isinstance(entry["source_commit"], str) or not COMMIT40.match(entry["source_commit"]):
            raise ManifestError("entry source_commit must be a full 40-hex commit SHA")
        if entry["review_status"] != "NOT_REVIEWED":
            raise ManifestError("entry review_status must be NOT_REVIEWED")


def create_evidence_manifest(engine_version: str, entries: list, *,
                             source_commit: str,
                             source_repository: str = "SINOSHOP-OPEN/oceanverify-engine",
                             trust_policy_version: str = TRUST_POLICY_VERSION) -> dict:
    manifest = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "engine_version": engine_version,
        "source_repository": source_repository,
        "source_commit": source_commit,
        "trust_policy_version": trust_policy_version,
        "entries": [dict(entry) for entry in entries] if isinstance(entries, list) else entries,
        "review_status": "NOT_REVIEWED",
    }
    validate_evidence_manifest(manifest)
    return manifest
