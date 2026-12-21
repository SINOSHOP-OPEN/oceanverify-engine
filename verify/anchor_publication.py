# -*- coding: utf-8 -*-
"""OVC-10: independent verification of a publicly published external anchor.

The external anchor of a release must live OUTSIDE the archive it describes,
otherwise an editor could rewrite the anchor and the manifest together. This
tool checks that the anchor was published where a third party can reach it,
and that the publication carries a verifiable time and a verifiable publisher
identity.

The publication has two halves and this tool checks both.

  The carrier
    A public HTTPS object store, independent of the repository that holds the
    archive. It carries the bytes of the anchor. The carrier is a retrieval
    path; it is not the trust anchor.

  The transparency log
    A public append only log operated independently of the publisher. It
    holds an entry that commits to the digest of the anchor, that is signed
    by the publisher key, and that carries an integration time. The log
    signs the entry, proves that the entry is in its tree and publishes a
    signed checkpoint, so the publication time is verifiable and the entry
    cannot be rewritten unnoticed.

A verifier needs nothing but the anchor bytes. The digest of those bytes
locates the entry in the log, and the entry carries the publisher key, the
publisher signature and the integration time. The publication record of the
repository is an optional convenience: it names the carrier and the entry,
and it pins the log key fingerprint. It is never trusted on its own.

Statuses: MATCH / MISMATCH / INDETERMINATE / BLOCKED. There is no PASS.
A MATCH means that the published anchor bytes, the entry in the transparency
log, the publisher signature and the log signatures agree with each other.
It is NOT an audit opinion, NOT a statement of engineering validity, NOT a
safety claim, NOT a regulatory statement and NOT an attestation that the
publisher is trustworthy. The publisher identity is checked as a key; the
trustworthiness of the publisher is not judged and stays NOT_JUDGED.

Usage:
  python verify/anchor_publication.py --anchor external-anchor.json
  python verify/anchor_publication.py --record reports/release/anchor-publication.json
  python verify/anchor_publication.py --anchor external-anchor.json --json

Exit codes: 0 = MATCH, 2 = MISMATCH, 3 = INDETERMINATE or BLOCKED,
1 = usage error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import transparency_log as log  # noqa: E402

REPORT_SCHEMA = "OV-ANCHOR-PUBLICATION-REPORT-1"
RECORD_SCHEMA = "OV-ANCHOR-PUBLICATION-1"
DEFAULT_LOG_BASE = "https://rekor.sigstore.dev"
DEFAULT_RECORD_REL = "reports/release/anchor-publication.json"

HEX64 = 64


class Report:
    """The outcome of a publication check."""

    def __init__(self):
        self.status = "BLOCKED"
        self.findings = []
        self.checks = {}
        self.bound = {}
        self.observed = {}
        self.unavailable = []
        self.notes = []

    def fail(self, code: str) -> None:
        """A check ran and disagreed."""
        self.findings.append(code)

    def unreachable(self, code: str) -> None:
        """Something could not be obtained, so nothing can be concluded."""
        self.findings.append(code)
        self.unavailable.append(code)

    def note(self, code: str) -> None:
        """An observation that is expected and changes no conclusion."""
        self.notes.append(code)


def _load_json(path: Path):
    """The parsed content of a JSON file, and the failure type when it fails."""
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported as a finding
        return None, type(exc).__name__


def _hex_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_hex(value, length: int = HEX64) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    return all(char in "0123456789abcdef" for char in value.lower())


def _entry_body(entry: dict):
    """The canonical bytes of a log entry, and the parsed body."""
    raw = base64.b64decode(entry["body"])
    try:
        return raw, json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001 - the caller reports it
        return raw, None


def _fetch_log_key(base_url: str, report: Report):
    status, body = log.http_get(base_url.rstrip("/") + "/api/v1/log/publicKey")
    if status != 200:
        report.unreachable("LOG_PUBLIC_KEY_UNREACHABLE:%d" % status)
        return None
    text = body.decode("utf-8", "replace").strip()
    if text.startswith('"'):
        try:
            text = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            report.fail("LOG_PUBLIC_KEY_UNPARSEABLE:" + type(exc).__name__)
            return None
    try:
        return log.public_key_from_pem(text)
    except log.LogError as exc:
        report.fail("LOG_PUBLIC_KEY_UNREADABLE:" + str(exc))
        return None


def _fetch_entry_by_uuid(base_url: str, uuid: str, report: Report):
    url = "%s/api/v1/log/entries/%s" % (base_url.rstrip("/"), uuid)
    status, body = log.http_get(url)
    if status != 200:
        report.unreachable("LOG_ENTRY_UNREACHABLE:%d" % status)
        return None, None
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        report.fail("LOG_ENTRY_UNPARSEABLE:" + type(exc).__name__)
        return None, None
    if isinstance(payload, dict) and uuid in payload:
        return uuid, payload[uuid]
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(value, dict):
                return key, value
    report.fail("LOG_ENTRY_UNEXPECTED_SHAPE")
    return None, None


def _search_entry_by_digest(base_url: str, digest: str, report: Report):
    """Locate an entry by the digest of the artifact it commits to."""
    url = "%s/api/v1/log/entries/retrieve" % base_url.rstrip("/")
    payload = json.dumps({"hash": digest}).encode("utf-8")
    status, body = log.http_post(url, payload, "application/json")
    if status != 200:
        report.unreachable("LOG_SEARCH_UNREACHABLE:%d" % status)
        return None, None
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        report.fail("LOG_SEARCH_UNPARSEABLE:" + type(exc).__name__)
        return None, None
    if not isinstance(payload, dict) or not payload:
        report.unreachable("LOG_SEARCH_WITHOUT_ENTRY")
        return None, None
    for uuid, entry in payload.items():
        if isinstance(entry, dict):
            return uuid, entry
    report.fail("LOG_SEARCH_UNEXPECTED_SHAPE")
    return None, None


def _entry_spec(entry: dict):
    body = entry.get("body")
    if not isinstance(body, str):
        return None, None
    try:
        raw = base64.b64decode(body)
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001 - the caller reports it
        return None, None
    return raw, parsed


def _verify_publication(anchor_bytes: bytes, entry: dict, log_key,
                        report: Report) -> None:
    """Check the log side of a publication against the anchor bytes."""
    digest = hashlib.sha256(anchor_bytes).hexdigest()
    report.observed["anchor_sha256"] = digest

    raw, body = _entry_spec(entry)
    if body is None:
        report.fail("LOG_ENTRY_BODY_UNREADABLE")
        return
    report.checks["entry_body_readable"] = True

    spec = body.get("spec") or {}
    data = spec.get("data") or {}
    hash_block = data.get("hash") or {}
    logged_digest = str(hash_block.get("value", "")).lower()
    algorithm = str(hash_block.get("algorithm", "")).lower()
    if algorithm and algorithm != "sha256":
        report.fail("ENTRY_HASH_ALGORITHM_UNEXPECTED:" + algorithm)
        report.checks["anchor_digest_matches_entry"] = False
    elif logged_digest != digest:
        report.fail("ANCHOR_DIGEST_DIFFERS_FROM_ENTRY")
        report.checks["anchor_digest_matches_entry"] = False
    else:
        report.checks["anchor_digest_matches_entry"] = True

    # --- the publisher signature carried by the entry ----------------------
    signature_block = spec.get("signature") or {}
    signature_raw = signature_block.get("content")
    key_block = signature_block.get("publicKey") or {}
    key_raw = key_block.get("content")
    if not signature_raw or not key_raw:
        report.fail("ENTRY_WITHOUT_PUBLISHER_SIGNATURE")
        report.checks["publisher_signature"] = False
    else:
        try:
            signature = base64.b64decode(signature_raw)
            key_text = base64.b64decode(key_raw).decode("utf-8", "replace")
            publisher = log.public_key_from_pem(key_text)
        except Exception as exc:  # noqa: BLE001
            report.fail("PUBLISHER_KEY_UNREADABLE:" + type(exc).__name__)
            report.checks["publisher_signature"] = False
        else:
            report.observed["publisher_identity"] = publisher["subject"]
            report.observed["publisher_key_fingerprint"] = publisher["fingerprint"]
            report.observed["publisher_key_kind"] = publisher["kind"]
            if log.p256_verify(publisher["point"], anchor_bytes, signature):
                report.checks["publisher_signature"] = True
            else:
                report.fail("PUBLISHER_SIGNATURE_DOES_NOT_VERIFY")
                report.checks["publisher_signature"] = False

    # --- the inclusion proof ----------------------------------------------
    verification = entry.get("verification") or {}
    proof = verification.get("inclusionProof")
    if not isinstance(proof, dict):
        report.fail("ENTRY_WITHOUT_INCLUSION_PROOF")
        report.checks["inclusion_proof"] = False
    else:
        try:
            hashes = [bytes.fromhex(item) for item in proof.get("hashes") or []]
            root = log.root_from_inclusion_proof(
                int(proof.get("logIndex")), int(proof.get("treeSize")),
                log.hash_leaf(raw), hashes)
            expected = bytes.fromhex(str(proof.get("rootHash")))
        except Exception as exc:  # noqa: BLE001
            report.fail("INCLUSION_PROOF_UNREADABLE:" + type(exc).__name__)
            report.checks["inclusion_proof"] = False
        else:
            if root == expected:
                report.checks["inclusion_proof"] = True
                report.observed["root_hash"] = expected.hex()
                report.observed["tree_size"] = int(proof.get("treeSize"))
                report.observed["log_index"] = int(proof.get("logIndex"))
            else:
                report.fail("INCLUSION_PROOF_DOES_NOT_REACH_THE_ROOT")
                report.checks["inclusion_proof"] = False

    # --- the signed checkpoint --------------------------------------------
    if not isinstance(proof, dict):
        report.checks["checkpoint_signature"] = False
    else:
        try:
            checkpoint = log.parse_checkpoint(str(proof.get("checkpoint")))
        except Exception as exc:  # noqa: BLE001
            report.fail("CHECKPOINT_UNREADABLE:" + type(exc).__name__)
            report.checks["checkpoint_signature"] = False
        else:
            report.observed["checkpoint_origin"] = checkpoint["origin"]
            report.observed["checkpoint_size"] = checkpoint["size"]
            signature_line = checkpoint["signatures"][0]
            if signature_line["key_hint"] != log_key["key_hint"]:
                report.fail("CHECKPOINT_KEY_HINT_DOES_NOT_MATCH_THE_LOG_KEY")
                report.checks["checkpoint_signature"] = False
            elif not log.p256_verify(log_key["point"],
                                     checkpoint["note"].encode("utf-8"),
                                     signature_line["signature"]):
                report.fail("CHECKPOINT_SIGNATURE_DOES_NOT_VERIFY")
                report.checks["checkpoint_signature"] = False
            else:
                report.checks["checkpoint_signature"] = True
            if report.checks.get("inclusion_proof") and \
                    checkpoint["root_hash"] != bytes.fromhex(str(proof.get("rootHash"))):
                report.fail("CHECKPOINT_ROOT_DIFFERS_FROM_THE_INCLUSION_PROOF")
                report.checks["checkpoint_root"] = False
            elif report.checks.get("inclusion_proof"):
                report.checks["checkpoint_root"] = True

    # --- the signed entry timestamp ---------------------------------------
    timestamp = verification.get("signedEntryTimestamp")
    if not timestamp:
        report.fail("ENTRY_WITHOUT_SIGNED_ENTRY_TIMESTAMP")
        report.checks["signed_entry_timestamp"] = False
    else:
        try:
            bundle = log.signed_entry_timestamp_bundle(entry)
            canonical = log.jcs_canonicalize(bundle)
            signature = base64.b64decode(timestamp)
        except Exception as exc:  # noqa: BLE001
            report.fail("SIGNED_ENTRY_TIMESTAMP_UNREADABLE:" + type(exc).__name__)
            report.checks["signed_entry_timestamp"] = False
        else:
            if log.p256_verify(log_key["point"], canonical, signature):
                report.checks["signed_entry_timestamp"] = True
            else:
                report.fail("SIGNED_ENTRY_TIMESTAMP_DOES_NOT_VERIFY")
                report.checks["signed_entry_timestamp"] = False

    report.observed["integrated_time"] = entry.get("integratedTime")
    report.observed["log_id"] = entry.get("logID")


def _cross_check_record(record: dict, uuid: str, entry: dict, proof: dict,
                        log_key, report: Report) -> None:
    """Compare the publication record with what the log actually holds."""
    block = record.get("transparency_log") or {}
    expectations = (
        ("entry_uuid", uuid),
        ("log_index", proof.get("logIndex") if isinstance(proof, dict) else None),
        ("integrated_time", entry.get("integratedTime")),
        ("log_id", entry.get("logID")),
    )
    for field, observed in expectations:
        wanted = block.get(field)
        if wanted is None or observed is None:
            continue
        if str(wanted).lower() != str(observed).lower():
            report.fail("RECORD_FIELD_DIFFERS_FROM_THE_LOG:" + field)
            report.bound[field] = {"expected": wanted, "observed": observed,
                                   "bound": False}
        else:
            report.bound[field] = {"expected": wanted, "observed": observed,
                                   "bound": True}
    pinned = block.get("log_public_key_sha256")
    if pinned:
        if str(pinned).lower() != log_key["fingerprint"].lower():
            report.fail("LOG_KEY_FINGERPRINT_DIFFERS_FROM_THE_RECORD")
            report.bound["log_public_key_sha256"] = {
                "expected": pinned, "observed": log_key["fingerprint"],
                "bound": False}
        else:
            report.bound["log_public_key_sha256"] = {
                "expected": pinned, "observed": log_key["fingerprint"],
                "bound": True}
    # The tree head of an append only log moves as entries are added, so the
    # size, the root hash and the checkpoint observed at the moment of the
    # publication are a record of that moment and not a binding. A verifier
    # that sees a later tree head learns that the log grew, which is what an
    # append only log is supposed to do.
    head = record.get("tree_head_at_publication") or {}
    if head and isinstance(proof, dict):
        observed_head = {
            "tree_size": proof.get("treeSize"),
            "root_hash": proof.get("rootHash"),
            "checkpoint_sha256": hashlib.sha256(
                str(proof.get("checkpoint", "")).encode("utf-8")).hexdigest(),
        }
        for field, observed in observed_head.items():
            wanted = head.get(field)
            if wanted is None or observed is None:
                continue
            if str(wanted).lower() != str(observed).lower():
                report.note("TREE_HEAD_ADVANCED_SINCE_THE_PUBLICATION:" + field)
            report.observed["tree_head_at_publication_" + field] = {
                "at_publication": wanted, "observed_now": observed}
    publisher = (record.get("publisher") or {})
    pinned_publisher = publisher.get("public_key_fingerprint")
    observed_publisher = report.observed.get("publisher_key_fingerprint")
    if pinned_publisher and observed_publisher:
        if str(pinned_publisher).lower() != str(observed_publisher).lower():
            report.fail("PUBLISHER_KEY_FINGERPRINT_DIFFERS_FROM_THE_RECORD")
            report.bound["publisher_key_fingerprint"] = {
                "expected": pinned_publisher, "observed": observed_publisher,
                "bound": False}
        else:
            report.bound["publisher_key_fingerprint"] = {
                "expected": pinned_publisher, "observed": observed_publisher,
                "bound": True}


def verify(anchor_path: Path | None, record_path: Path | None,
           log_base: str, allow_search: bool = True) -> dict:
    report = Report()
    record = None
    if record_path is not None:
        if not record_path.is_file():
            report.unreachable("PUBLICATION_RECORD_FILE_UNAVAILABLE")
            return _finish(report)
        record, error = _load_json(record_path)
        if record is None:
            report.unreachable("PUBLICATION_RECORD_UNPARSEABLE:" + str(error))
            return _finish(report)
        schema = str(record.get("record_schema", ""))
        if schema and schema != RECORD_SCHEMA:
            report.fail("PUBLICATION_RECORD_SCHEMA_UNEXPECTED:" + schema)
            return _finish(report)
        report.checks["record_schema"] = True

    anchor_bytes = None
    if anchor_path is not None:
        if not anchor_path.is_file():
            report.unreachable("ANCHOR_FILE_UNAVAILABLE")
            return _finish(report)
        anchor_bytes = anchor_path.read_bytes()
        report.checks["anchor_bytes_obtained"] = True
    elif record is not None:
        carrier = (record.get("anchor") or {}).get("carrier") or {}
        url = carrier.get("url")
        if not url:
            report.unreachable("PUBLICATION_RECORD_WITHOUT_CARRIER_URL")
            return _finish(report)
        status, body = log.http_get(url)
        if status != 200:
            report.unreachable("ANCHOR_CARRIER_UNREACHABLE:%d" % status)
            return _finish(report)
        anchor_bytes = body
        report.checks["anchor_bytes_obtained"] = True
        report.observed["carrier_url"] = url
    else:
        report.unreachable("NO_ANCHOR_AND_NO_RECORD")
        return _finish(report)

    digest = hashlib.sha256(anchor_bytes).hexdigest()
    report.observed["anchor_sha256"] = digest
    if record is not None:
        wanted = str((record.get("anchor") or {}).get("sha256", "")).lower()
        if wanted and wanted != digest:
            report.fail("ANCHOR_DIGEST_DIFFERS_FROM_THE_RECORD")
            report.bound["anchor_sha256"] = {"expected": wanted, "observed": digest,
                                             "bound": False}
        elif wanted:
            report.bound["anchor_sha256"] = {"expected": wanted, "observed": digest,
                                             "bound": True}

    log_key = _fetch_log_key(log_base, report)
    if log_key is None:
        return _finish(report)
    report.observed["log_key_fingerprint"] = log_key["fingerprint"]

    entry = None
    uuid = None
    if record is not None:
        block = record.get("transparency_log") or {}
        wanted = block.get("entry_uuid")
        if wanted:
            uuid, entry = _fetch_entry_by_uuid(log_base, str(wanted), report)
    if entry is None and allow_search:
        uuid, entry = _search_entry_by_digest(log_base, digest, report)
    if entry is None:
        report.unreachable("NO_LOG_ENTRY_FOR_THE_ANCHOR")
        return _finish(report)
    report.checks["log_entry_obtained"] = True

    _verify_publication(anchor_bytes, entry, log_key, report)
    if record is not None:
        _cross_check_record(record, uuid, entry,
                            entry.get("verification", {}).get("inclusionProof"),
                            log_key, report)
    return _finish(report)


def _finish(report: Report) -> dict:
    failed = [key for key, value in report.checks.items() if value is False]
    if failed:
        report.status = "MISMATCH"
    elif report.unavailable:
        report.status = "INDETERMINATE"
    elif report.checks:
        report.status = "MATCH"
    else:
        report.status = "INDETERMINATE"
    return {
        "report_type": "ANCHOR_PUBLICATION_VERIFICATION",
        "report_schema": REPORT_SCHEMA,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": report.status,
        "checks": report.checks,
        "findings": report.findings,
        "notes": report.notes,
        "bound": report.bound,
        "observed": report.observed,
        "review_status": "NOT_REVIEWED",
        "engineering_validity": "NOT_JUDGED",
        "trust_verification_status": "NOT_JUDGED",
        "publisher_trust": "NOT_JUDGED",
        "note": ("Software and evidence layer only. A MATCH states that the "
                 "published anchor bytes, the entry in the transparency log, "
                 "the publisher signature and the signatures of the log agree "
                 "with each other. It is not an audit opinion, not an "
                 "engineering validity statement, not a safety claim, not a "
                 "regulatory statement and not a statement that the publisher "
                 "is trustworthy. The publisher identity is checked as a key; "
                 "the trustworthiness of the publisher stays NOT_JUDGED."),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-10 independent check of a public anchor publication.")
    parser.add_argument("--anchor", help="local file holding the published anchor bytes")
    parser.add_argument("--record", help="publication record of the repository")
    parser.add_argument("--log-base-url", default=DEFAULT_LOG_BASE,
                        help="base URL of the transparency log")
    parser.add_argument("--no-search", action="store_true",
                        help="do not look the entry up by the digest of the anchor")
    parser.add_argument("--json", action="store_true", help="emit the full JSON report")
    args = parser.parse_args()

    if not args.anchor and not args.record:
        print("USAGE: an anchor file or a publication record is required")
        return 1

    anchor = Path(args.anchor).resolve() if args.anchor else None
    record = Path(args.record).resolve() if args.record else None
    if record is None and anchor is not None:
        default_record = Path(__file__).resolve().parent.parent / DEFAULT_RECORD_REL
        if default_record.is_file():
            record = default_record
            print("PUBLICATION_RECORD_AUTOLOADED=" + DEFAULT_RECORD_REL)

    result = verify(anchor, record, args.log_base_url, not args.no_search)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("PUBLICATION_STATUS=" + result["status"])
        for key, value in sorted(result["checks"].items()):
            print("CHECK %-34s %s" % (key, "YES" if value is True else
                                      ("NO" if value is False else value)))
        for key, value in sorted(result["bound"].items()):
            print("BOUND %-34s %s" % (key, "YES" if value["bound"] else "NO"))
        for key, value in sorted(result["observed"].items()):
            print("OBSERVED %-33s %s" % (key, value))
        for finding in result["findings"]:
            print("FINDING=" + finding)
        for note in result["notes"]:
            print("NOTE=" + note)
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 3, "BLOCKED": 3}.get(
        result["status"], 3)


if __name__ == "__main__":
    raise SystemExit(main())
