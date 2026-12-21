# -*- coding: utf-8 -*-
"""OVC-11A: internal check of the offline anchor publication bundle.

The bundle of OVC-11A holds the whole evidence of one publication of the
external anchor. This check confirms that the bundle is intact and that it is
self consistent: every file agrees with the digest the manifest gives it, the
manifest agrees with the schema of the bundle, the formats the manifest names
are formats this verifier knows, and a consistency proof that the manifest
claims to be valid is recomputed rather than taken on trust.

The bytes of the anchor are not part of the bundle. They live outside the
archive that the anchor describes, and the reader supplies them. When they
are supplied, the binding of the bundle to the anchor is checked as well.

  python tools/verify_anchor_bundle.py
  python tools/verify_anchor_bundle.py --anchor /path/to/external-anchor.json

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only. A MATCH states that the evidence agrees with
itself. It is not an audit opinion, not an engineering validity statement, not
a safety claim, not a regulatory statement and not a statement that the
publisher is trustworthy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "verify"))
import anchor_bundle  # noqa: E402
import bundle_schema  # noqa: E402
import transparency_log as log  # noqa: E402

BUNDLE_REL = "reports/release/anchor-publication"
SCHEMA_REL = "verify/anchor-bundle.schema.json"
RECORD_REL = "reports/release/anchor-publication.json"

# The formats this verifier knows how to read. A bundle that names anything
# else is refused, not read with a guess.
SUPPORTED_LOG_API = ("v1",)
SUPPORTED_ENTRY_FORMAT = ("hashedrekord/v0.0.1",)
SUPPORTED_CHECKPOINT_FORMAT = ("signed-note/v1",)
SUPPORTED_TIMESTAMP_MECHANISM = ("rfc3161",)
SUPPORTED_PROFILE = ("OV-ANCHOR-VERIFICATION-PROFILE-1",)

# The files a bundle has to hold. A file that is missing cannot be digested
# and is not a bundle.
REQUIRED_FILES = (
    "anchor-digest.json",
    "published-tree-head.json",
    "rekor-entry.json",
    "inclusion-proof.json",
    "checkpoint.txt",
    "checkpoint-public-key",
    "publisher-certificate.pem",
    "publisher-signature",
    "consistency-proof.json",
    "timestamp-proof.json",
    "publisher-key-timestamp.json",
    "timestamp-authority-certificate.pem",
    "timestamp-authority-root.pem",
)


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def check_integrity(bundle_dir: Path, schema_path: Path, record_path: Path) -> tuple:
    """The integrity of the bundle itself; return (status, findings)."""
    findings = []
    schema, error = _load(schema_path)
    if schema is None:
        return "BLOCKED", ["BUNDLE_SCHEMA_UNREADABLE:" + error]
    manifest, error = _load(bundle_dir / "bundle-manifest.json")
    if manifest is None:
        return "BLOCKED", ["BUNDLE_MANIFEST_UNREADABLE:" + error]

    try:
        failures = bundle_schema.validate(manifest, schema)
    except bundle_schema.SchemaError as exc:
        return "BLOCKED", ["BUNDLE_SCHEMA_UNSUPPORTED:" + str(exc)]
    for failure in failures:
        findings.append("BUNDLE_SCHEMA_VIOLATION:" + failure)

    unsupported = []
    if manifest.get("verification_profile_version") not in SUPPORTED_PROFILE:
        unsupported.append("verification_profile_version")
    if manifest.get("log_api_generation") not in SUPPORTED_LOG_API:
        unsupported.append("log_api_generation")
    if manifest.get("entry_format_version") not in SUPPORTED_ENTRY_FORMAT:
        unsupported.append("entry_format_version")
    if manifest.get("checkpoint_format_version") not in SUPPORTED_CHECKPOINT_FORMAT:
        unsupported.append("checkpoint_format_version")
    if manifest.get("timestamp_mechanism") not in SUPPORTED_TIMESTAMP_MECHANISM:
        unsupported.append("timestamp_mechanism")
    if unsupported:
        findings.append("BUNDLE_FORMAT_UNSUPPORTED:" + ",".join(sorted(unsupported)))
        return "BLOCKED", findings

    files = manifest.get("files") or {}
    for name in REQUIRED_FILES:
        if name not in files:
            findings.append("BUNDLE_FILE_NOT_DECLARED:" + name)
    for name in sorted(files):
        path = bundle_dir / name
        if not path.is_file():
            findings.append("BUNDLE_FILE_MISSING:" + name)
            continue
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != (files[name] or {}).get("sha256"):
            findings.append("BUNDLE_FILE_DIGEST_MISMATCH:" + name)
        elif len(raw) != (files[name] or {}).get("size_bytes"):
            findings.append("BUNDLE_FILE_SIZE_MISMATCH:" + name)

    # The state of the log at the moment of the publication is in the bundle
    # and in the publication record, and the two have to agree. A bundle that
    # carries another state would make its consistency proof prove something
    # else.
    head, error = _load(bundle_dir / "published-tree-head.json")
    record, error2 = _load(record_path)
    if head is not None and record is not None:
        published = record.get("tree_head_at_publication") or {}
        for field in ("tree_size", "root_hash"):
            if head.get(field) != published.get(field):
                findings.append("PUBLISHED_TREE_HEAD_DOES_NOT_MATCH_THE_RECORD:%s" % field)

    if findings:
        return "MISMATCH", findings
    return "MATCH", findings


def check_consistency(bundle_dir: Path) -> tuple:
    """Recompute the consistency proof the bundle carries; return (status, findings)."""
    findings = []
    consistency, error = _load(bundle_dir / "consistency-proof.json")
    inclusion, error2 = _load(bundle_dir / "inclusion-proof.json")
    published, error3 = _load(bundle_dir / "published-tree-head.json")
    if consistency is None or inclusion is None or published is None:
        return "INDETERMINATE", ["CONSISTENCY_INPUTS_UNREADABLE"]
    status = str(consistency.get("status"))
    if status != "VALID":
        # The bundle says the proof cannot be checked. That is an open state
        # and not a failure, but it is not a verified proof either.
        findings.append("CONSISTENCY_PROOF_NOT_VERIFIABLE:%s" % status)
        return "INDETERMINATE", findings
    try:
        hashes = [bytes.fromhex(item) for item in consistency.get("hashes") or []]
        old_size = int(published.get("tree_size"))
        old_root = bytes.fromhex(str(published.get("root_hash")))
        new_size = int(inclusion.get("tree_size"))
        new_root = bytes.fromhex(str(inclusion.get("root_hash")))
    except Exception as exc:  # noqa: BLE001
        return "MISMATCH", ["CONSISTENCY_ROOTS_UNREADABLE:" + type(exc).__name__]
    holds, reason = log.verify_consistency(old_size, new_size, hashes, old_root, new_root)
    if not holds:
        findings.append("CONSISTENCY_PROOF_DOES_NOT_HOLD:" + reason)
        return "MISMATCH", findings
    findings.append("CONSISTENCY_PROOF_RECOMPUTED")
    return "MATCH", findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-11A internal check of the offline anchor publication bundle.")
    parser.add_argument("--bundle", help="directory of the bundle")
    parser.add_argument("--anchor", help="file of the anchor bytes, when the reader holds them")
    parser.add_argument("--schema", help="path of the schema of the manifest")
    parser.add_argument("--record", help="path of the publication record of OVC-10")
    args = parser.parse_args()

    bundle_dir = Path(args.bundle) if args.bundle else (BASE / BUNDLE_REL)
    schema_path = Path(args.schema) if args.schema else (BASE / SCHEMA_REL)
    record_path = Path(args.record) if args.record else (BASE / RECORD_REL)
    if not bundle_dir.is_dir():
        print("BUNDLE_INTEGRITY=BLOCKED")
        print("  BUNDLE_DIRECTORY_MISSING:%s" % bundle_dir)
        print("ANCHOR_BUNDLE=BLOCKED")
        return 3

    status, findings = check_integrity(bundle_dir, schema_path, record_path)
    print("BUNDLE_INTEGRITY=" + status)
    for finding in findings:
        print("  " + finding)

    consistency_status, consistency_findings = check_consistency(bundle_dir)
    print("BUNDLE_CONSISTENCY=" + consistency_status)
    for finding in consistency_findings:
        print("  " + finding)

    binding_status = "INDETERMINATE"
    if args.anchor:
        report = anchor_bundle.verify(bundle_dir, Path(args.anchor).resolve())
        binding_status = report["status"]
        print("BUNDLE_BINDING=" + binding_status)
        for name in sorted(report["checks"]):
            value = report["checks"][name]
            print("  CHECK %-36s %s" % (name, {True: "YES", False: "NO", None: "OPEN"}[value]))
        for finding in report["findings"]:
            print("  FINDING=" + finding)
    else:
        print("BUNDLE_BINDING=INDETERMINATE")
        print("  ANCHOR_BYTES_NOT_SUPPLIED:The bytes of the anchor are outside the "
              "bundle by design, so the binding of the bundle to the anchor is "
              "not evaluated here.")

    order = {"MATCH": 0, "INDETERMINATE": 1, "MISMATCH": 2, "BLOCKED": 3}
    overall = max([status, consistency_status, binding_status], key=lambda item: order[item])
    print("ANCHOR_BUNDLE=%s" % overall)
    return {"MATCH": 0, "INDETERMINATE": 0, "MISMATCH": 2, "BLOCKED": 3}[overall]


if __name__ == "__main__":
    raise SystemExit(main())
