# -*- coding: utf-8 -*-
"""OVC-11 round 26 (R26-01): check that external proofs bind the current anchor.

Round 28 (R28-02) adds a strict separation between source-map CURRENCY and
source-map AUTHENTICITY. A CURRENT map only means the recorded per-field
digests match the files on disk right now. It does not mean those files were
never replaced. Authenticity requires an independent historical witness and is
always reported as NOT_JUDGED by this tool; a declared claim of AUTHENTICATED
is rejected as an overclaim.

The publication of round 25 rebuilt the publication manifest, the artifact
list and the release integrity anchor, so the digest of the release anchor
changed. The external witnesses obtained in rounds 21 to 24 -- the Rekor
entry, the publisher signature, the inclusion proof, the RFC 3161 time stamp
and the long term mirror -- commit to the bytes of a DIFFERENT object: the
external anchor. A proof that commits to one digest does not commit to
another. This check refuses to let an old proof be reported as a proof of a
new anchor.

Two different objects are named on purpose:

  * the EXTERNAL ANCHOR (OV-EXTERNAL-ANCHOR-2) is the fixed publication
    snapshot. Its bytes live outside the archive it describes. The witnesses
    commit to the digest of those bytes.
  * the RELEASE INTEGRITY ANCHOR (OV-RELEASE-ANCHOR-1) is the internal digest
    of the release chain. It was rebuilt in round 25 and its digest changed.

The check collects the digest that every witness commits to and compares them
with the current release anchor:

  * witnesses that disagree with one another -> MISMATCH;
  * a claim that the historical proofs bind the current release anchor when
    their digests differ -> MISMATCH;
  * no such claim, and the current release anchor has no witness of its own ->
    INDETERMINATE (the honest state today);
  * a current release anchor that is itself witnessed -> MATCH.

To avoid a circular digest dependency the witnessed snapshot is fixed first
and the witness records are added afterwards as independent evidence. This
tool never rewrites the snapshot it describes and never derives the witness
digest from the release anchor it is asked to check.

  python tools/verify_anchor_binding.py
  python tools/verify_anchor_binding.py --anchor-bytes /path/to/external-anchor.json

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent

BINDING_REL = "reports/release/anchor-binding.json"
PUBLICATION_REL = "reports/release/anchor-publication.json"
BUNDLE_MANIFEST_REL = "reports/release/anchor-publication/bundle-manifest.json"
TIMESTAMP_REL = "reports/release/anchor-publication/timestamp-proof.json"
PRESERVATION_REL = "reports/release/preservation-mirrors.json"
RELEASE_ANCHOR_REL = "reports/release/release-anchor.json"

BINDING_SCHEMA = "OV-ANCHOR-BINDING-1"
VERDICTS = ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")

# R27-01: every digest field must name the raw evidence file it is read from
# and that file's byte SHA-256. These paths are fixed here so a report cannot
# point a reader at a different file and still look reasonable. The map is
# checked against the record, not trusted from it.
EVIDENCE_SOURCE_FIELDS = {
    "current_release_anchor_sha256": "reports/release/release-anchor.json",
    "witnessed_anchor_sha256": "reports/release/anchor-publication.json",
    "timestamped_object_sha256": "reports/release/anchor-publication/timestamp-proof.json",
    "preserved_anchor_sha256": "reports/release/preservation-mirrors.json",
}
BINDING_FIELDS = (
    "current_release_anchor_sha256",
    "witnessed_anchor_sha256",
    "timestamped_object_sha256",
    "preserved_anchor_sha256",
    "anchor_binding_status",
)
# A claim of binding is a separate statement from the digests. Only an
# external witness may raise the binding status; the publisher merely records
# what the witnesses commit to.
CLAIM_KINDS = (
    "NO_CLAIM_PENDING_EXTERNAL_WITNESS",
    "HISTORICAL_PROOFS_BIND_CURRENT_RELEASE_ANCHOR",
    "CURRENT_RELEASE_ANCHOR_WITNESSED",
)


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def _digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except Exception:  # noqa: BLE001 - the caller reports the absent path
        return ""


def collect_witness_digests(base: Path) -> tuple:
    """Return (map of witness name to digest, findings).

    Every digest is read from a separate witness record. The map is built
    from the records and not copied from the binding report, so a report that
    restates a different value is caught by the field check.
    """
    findings = []
    digests = {}

    pub, err = _load(base / PUBLICATION_REL)
    if pub is None:
        findings.append("ANCHOR_PUBLICATION_UNREADABLE:" + err)
    else:
        digests["rekor_and_signature"] = str((pub.get("anchor") or {}).get("sha256") or "")

    manifest, err = _load(base / BUNDLE_MANIFEST_REL)
    if manifest is None:
        findings.append("BUNDLE_MANIFEST_UNREADABLE:" + err)
    else:
        digests["bundle_manifest"] = str((manifest.get("anchor") or {}).get("sha256") or "")

    stamp, err = _load(base / TIMESTAMP_REL)
    if stamp is None:
        findings.append("TIMESTAMP_PROOF_UNREADABLE:" + err)
    else:
        digests["rfc3161_timestamp"] = str(stamp.get("imprint") or "")

    preservation, err = _load(base / PRESERVATION_REL)
    if preservation is None:
        findings.append("PRESERVATION_RECORD_UNREADABLE:" + err)
    else:
        digests["long_term_mirror"] = str((preservation.get("subject") or {}).get("sha256") or "")

    for name, value in sorted(digests.items()):
        if not value:
            findings.append("WITNESS_DIGEST_MISSING:" + name)
    values = {value for value in digests.values() if value}
    if len(values) > 1:
        findings.append("WITNESSES_COMMIT_TO_DIFFERENT_DIGESTS")
    return digests, findings


def check(base: Path, anchor_bytes_path: Path | None = None) -> tuple:
    """Return (status, findings, fields, detail)."""
    findings = []
    binding, err = _load(base / BINDING_REL)
    if binding is None:
        return "BLOCKED", ["ANCHOR_BINDING_UNREADABLE:" + err], {}, {}
    if binding.get("binding_schema") != BINDING_SCHEMA:
        return "BLOCKED", ["ANCHOR_BINDING_SCHEMA_UNEXPECTED"], {}, {}

    # R27-01: the source map must be present, must name the exact raw evidence
    # file for each digest field, and must restate that file's byte digest.
    # A changed source pointer or a stale evidence digest is a mismatch: it
    # means the binding report no longer names the object it claims to name.
    # R28-02: CURRENCY (the map matches the files now) is kept distinct from
    # AUTHENTICITY (the files are the ones historically witnessed). This tool
    # never judges authenticity; it must read NOT_JUDGED and rejects any claim
    # to the contrary before the currency findings are even considered.
    declared_authenticity = str(binding.get("source_map_authenticity") or "")
    if declared_authenticity != "NOT_JUDGED":
        findings.append("SOURCE_MAP_AUTHENTICITY_OVERCLAIMED")
    sources = binding.get("evidence_sources") or {}
    if not sources:
        findings.append("EVIDENCE_SOURCE_MAP_MISSING")
    else:
        for name, expected_rel in EVIDENCE_SOURCE_FIELDS.items():
            entry = sources.get(name) or {}
            declared_rel = str(entry.get("evidence_file") or "")
            declared_sha = str(entry.get("evidence_source_sha256") or "")
            if declared_rel != expected_rel:
                findings.append("EVIDENCE_SOURCE_PATH_MISMATCH:" + name)
            actual_sha = _digest(base / expected_rel)
            if not actual_sha:
                findings.append("EVIDENCE_SOURCE_FILE_UNREADABLE:" + name)
            elif declared_sha != actual_sha:
                findings.append("EVIDENCE_SOURCE_DIGEST_STALE:" + name)
        derived = sources.get("anchor_binding_status") or {}
        if derived.get("evidence_source_sha256") is not None \
                or derived.get("evidence_file") is not None:
            findings.append("DERIVED_FIELD_MUST_NOT_POINT_AT_A_FILE")

    release, err = _load(base / RELEASE_ANCHOR_REL)
    if release is None:
        return "BLOCKED", ["RELEASE_ANCHOR_UNREADABLE:" + err], {}, {}
    current_release = str(release.get("anchor_sha256") or "")
    if not current_release:
        findings.append("CURRENT_RELEASE_ANCHOR_DIGEST_MISSING")

    digests, wf = collect_witness_digests(base)
    findings.extend(wf)
    witnessed = ""
    values = {value for value in digests.values() if value}
    if len(values) == 1:
        witnessed = values.pop()

    # The long term mirror and the time stamp are named separately in the
    # report, even though today they commit to the same bytes as the log.
    timestamped = digests.get("rfc3161_timestamp", "")
    preserved = digests.get("long_term_mirror", "")

    if anchor_bytes_path is not None:
        actual = _digest(anchor_bytes_path)
        if not actual:
            findings.append("ANCHOR_BYTES_UNREADABLE")
        elif witnessed and actual != witnessed:
            findings.append("ANCHOR_BYTES_DIFFER_FROM_THE_WITNESSES")
        elif actual:
            findings.append("ANCHOR_BYTES_DIGEST_CONFIRMED:" + actual)

    # R28-02: currency and authenticity are two independent reported fields.
    # source_map_status reflects whether the map matches the files on disk;
    # source_map_authenticity is never judged by a recomputed digest.
    if any(item.startswith("EVIDENCE_SOURCE_")
           or item == "DERIVED_FIELD_MUST_NOT_POINT_AT_A_FILE"
           for item in findings):
        source_map_status = "INVALID"
    else:
        source_map_status = "CURRENT"
    fields = {
        "current_release_anchor_sha256": current_release,
        "witnessed_anchor_sha256": witnessed,
        "timestamped_object_sha256": timestamped,
        "preserved_anchor_sha256": preserved,
        "source_map_status": source_map_status,
        "source_map_authenticity": "NOT_JUDGED",
    }

    # The published report must restate the measured values. A report that
    # names a digest the witnesses do not commit to is a mismatch, not a
    # harmless difference of wording.
    declared = binding.get("binding_fields") or {}
    for name in BINDING_FIELDS[:-1]:
        if declared.get(name) != fields.get(name):
            findings.append("BINDING_FIELD_DOES_NOT_MATCH_THE_EVIDENCE:" + name)
    declared_status = declared.get("anchor_binding_status")

    claim = binding.get("binding_claim") or {}
    kind = str(claim.get("kind") or "")
    if kind not in CLAIM_KINDS:
        findings.append("BINDING_CLAIM_KIND_UNKNOWN:" + kind)

    status = "INDETERMINATE"
    if witnessed and current_release:
        if witnessed == current_release:
            status = "MATCH"
            if kind == "NO_CLAIM_PENDING_EXTERNAL_WITNESS":
                findings.append("BINDING_CLAIM_UNDERCLAIMED")
        else:
            # The two objects differ. A claim that the old proofs bind the
            # new anchor is false and is a mismatch. Without such a claim the
            # honest state is that the new anchor has no witness yet.
            status = "INDETERMINATE"
            if kind == "HISTORICAL_PROOFS_BIND_CURRENT_RELEASE_ANCHOR":
                findings.append("HISTORICAL_PROOFS_DO_NOT_BIND_THE_CURRENT_ANCHOR")
                status = "MISMATCH"
            if kind == "CURRENT_RELEASE_ANCHOR_WITNESSED":
                findings.append("CURRENT_ANCHOR_WITNESS_CLAIM_CONTRADICTED")
                status = "MISMATCH"
    elif not witnessed:
        status = "INDETERMINATE"

    if declared_status in VERDICTS and declared_status != status \
            and declared_status != "INDETERMINATE":
        findings.append("BINDING_STATUS_OVERCLAIMED")
    fields["anchor_binding_status"] = status

    detail = {
        "witness_digests": digests,
        "claim_kind": kind,
        "declared_status": declared_status,
        "circular_dependency_rule": (
            "The witnessed snapshot is fixed before the witnesses are added. "
            "This check reads the witness digests from the witness records and "
            "never derives them from the release anchor it is asked to check, "
            "so attaching a witness cannot change the object it describes."),
        "scope_note": (
            "The external witnesses commit to the external anchor, not to the "
            "release integrity anchor rebuilt in round 25. A MATCH of the "
            "witness chain is not a statement that the current release anchor "
            "was witnessed and is not a statement of engineering validity, "
            "safety, regulatory compliance or publisher trust."),
        "source_map_currency_note": (
            "source_map_status=CURRENT means only that the recorded per-field "
            "digests match the files on disk now. It does not mean the files "
            "were never replaced, and it is never an authenticity verdict."),
        "source_map_authenticity_note": (
            "source_map_authenticity is always NOT_JUDGED. Recomputing a digest "
            "from a file cannot establish that the file is the one historically "
            "witnessed. Only an independent historical witness could change "
            "this, and this tool never claims one."),
        "supplementary_mapping_note": (
            "anchor-binding.json is a supplementary evidence map added AFTER "
            "publication. It is not content the original release anchor "
            "committed to, and it is not covered by the historical timestamp "
            "or the external witnesses."),
    }
    if any(item in findings for item in (
            "WITNESSES_COMMIT_TO_DIFFERENT_DIGESTS",
            "ANCHOR_BYTES_DIFFER_FROM_THE_WITNESSES",
            "HISTORICAL_PROOFS_DO_NOT_BIND_THE_CURRENT_ANCHOR",
            "CURRENT_ANCHOR_WITNESS_CLAIM_CONTRADICTED")):
        status = "MISMATCH"
        fields["anchor_binding_status"] = status
    if any(item.startswith("BINDING_FIELD_DOES_NOT_MATCH")
           or item.startswith("BINDING_CLAIM_KIND_UNKNOWN")
           or item in ("BINDING_STATUS_OVERCLAIMED",
                       "CURRENT_RELEASE_ANCHOR_DIGEST_MISSING")
           for item in findings):
        fields["anchor_binding_status"] = "MISMATCH"
    if any(item.startswith("EVIDENCE_SOURCE_")
           or item == "DERIVED_FIELD_MUST_NOT_POINT_AT_A_FILE"
           for item in findings):
        fields["anchor_binding_status"] = "MISMATCH"
    # An authenticity overclaim is a report defect: the publisher is asserting
    # a historical property that a self-recomputed digest cannot establish.
    if "SOURCE_MAP_AUTHENTICITY_OVERCLAIMED" in findings:
        fields["anchor_binding_status"] = "MISMATCH"
    return fields["anchor_binding_status"], findings, fields, detail


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="repository base directory")
    parser.add_argument("--anchor-bytes",
                        help="optional path to the bytes of the external anchor")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args()

    base = Path(args.base).resolve() if args.base else BASE
    anchor_path = Path(args.anchor_bytes).resolve() if args.anchor_bytes else None
    status, findings, fields, detail = check(base, anchor_path)

    report = {
        "report_type": "ANCHOR_BINDING_VERIFICATION",
        "report_schema": BINDING_SCHEMA + "-REPORT-1",
        "status": status,
        "binding_fields": fields,
        "detail": detail,
        "findings": findings,
        "review_status": "NOT_REVIEWED",
        "engineering_validity": "NOT_JUDGED",
        "trust_verification_status": "NOT_JUDGED",
        "publisher_trust": "NOT_JUDGED",
    }
    code = {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 0, "BLOCKED": 3}[status]

    if args.json:
        report["process_exit_code"] = code
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return code

    print("ANCHOR_BINDING=%s" % status)
    for name in BINDING_FIELDS:
        print("  %-34s %s" % (name, fields.get(name, "")))
    print("  %-34s %s" % ("source_map_status", fields.get("source_map_status", "")))
    print("  %-34s %s" % ("source_map_authenticity",
                          fields.get("source_map_authenticity", "")))
    for name in sorted(detail.get("witness_digests", {})):
        print("  WITNESS %-26s %s" % (name, detail["witness_digests"][name]))
    print("  CLAIM_KIND=%s" % detail.get("claim_kind", ""))
    for finding in findings:
        print("  FINDING=%s" % finding)
    print("VERIFICATION_STATUS=%s" % status)
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
