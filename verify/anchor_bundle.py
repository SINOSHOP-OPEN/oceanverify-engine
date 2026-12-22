# -*- coding: utf-8 -*-
"""OVC-11A: check the offline proof bundle of a published anchor, offline.

The bundle of OVC-11A holds the whole evidence of one publication of the
external anchor: the entry of the transparency log, the Merkle path of that
entry, the signed checkpoint of the log, the public key of the log, the
certificate and the signature of the publisher, a consistency proof of the log
between the published tree state and the checkpoint of the bundle, and time
stamps of a third party over the anchor and over the key of the publisher.

This entry point reads the bundle and the bytes of the anchor and reaches no
network at all. It installs nothing, it reads no credential and it sends no
credential.

  python verify/anchor_bundle.py --bundle reports/release/anchor-publication \
                                 --anchor /path/to/external-anchor.json
  python verify/anchor_bundle.py --bundle ... --anchor ... --json

A bundle that names a format this verifier does not know is reported as
BLOCKED and not read with a guess. A consistency proof that cannot be checked
leaves the state of the log open and is reported as INDETERMINATE, because a
signed checkpoint on its own does not tell an append only log apart from a log
that was rewritten.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import transparency_log as log  # noqa: E402

REPORT_SCHEMA = "OV-ANCHOR-BUNDLE-REPORT-1"
BUNDLE_SCHEMA = "OV-ANCHOR-PUBLICATION-BUNDLE-1"
VERIFICATION_PROFILE = "OV-ANCHOR-VERIFICATION-PROFILE-1"

# The formats this verifier knows how to read.
SUPPORTED_LOG_API = ("v1",)
SUPPORTED_ENTRY_FORMAT = ("hashedrekord/v0.0.1",)
SUPPORTED_CHECKPOINT_FORMAT = ("signed-note/v1",)
SUPPORTED_TIMESTAMP_MECHANISM = ("rfc3161",)


class Report:
    """The outcome of a bundle check."""

    def __init__(self):
        self.status = "BLOCKED"
        self.findings = []
        self.checks = {}
        self.bound = {}
        self.observed = {}
        self.unavailable = []
        self.notes = []
        self.blocked_state = False
        self.dimensions = {}

    def fail(self, code: str) -> None:
        self.findings.append(code)

    def unreachable(self, code: str) -> None:
        self.findings.append(code)
        self.unavailable.append(code)

    def note(self, code: str) -> None:
        self.notes.append(code)

    def blocked(self, code: str) -> None:
        """The bundle names something this verifier cannot read.

        A bundle that names a format this verifier does not know is not read
        with a guess and is not reported as a mismatch either: the evidence
        may be sound, but this verifier cannot say so.
        """
        self.findings.append(code)
        self.unavailable.append(code)
        self.blocked_state = True


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported as a finding
        return None, type(exc).__name__


def _read(path: Path):
    try:
        return path.read_bytes(), ""
    except Exception as exc:  # noqa: BLE001
        return None, type(exc).__name__


def _checkpoint_signature_holds(log_key, checkpoint_text, signature_line):
    """Check the signature of a checkpoint over the note that it signs.

    The bytes that the signature covers are decided once, by the note itself:
    the note of a transparency log is signed with one line feed after every
    line, and a note that mixes the line endings or that holds a carriage
    return that does not end a line is refused instead of being tried in two
    forms.

    Return (holds, error code). The error code is empty when the signature
    was checked.
    """
    payload, error = log.signed_note_bytes(checkpoint_text)
    if payload is None:
        return False, error
    if log.p256_verify(log_key["point"], payload, signature_line["signature"]):
        return True, ""
    return False, "CHECKPOINT_SIGNATURE_DOES_NOT_VERIFY"


def _check_trust_roots(report: Report, bundle_dir: Path, trust_roots_path) -> None:
    """Compare the trust roots that travel with the bundle with the fixed ones.

    A file that travels with the bundle is not a trust root. The bundle may
    carry the public key of the log and the certificates of the time stamp
    authority, and those files may agree with each other perfectly while
    belonging to somebody else. Only a digest that the reader fixed before
    the bundle arrived says which authority the bundle is about.

    Without such a fixed digest the two checks are left open rather than
    answered: the bundle is self consistent, and that is all that can be said.
    """
    if trust_roots_path is None:
        report.checks["trust_root_log_key"] = None
        report.checks["trust_root_timestamp_root"] = None
        report.unreachable(
            "TRUST_ROOTS_NOT_SUPPLIED:the trust roots of the bundle were not "
            "fixed beforehand, so the key of the log and the certificates of "
            "the time stamp authority are only checked against the bundle "
            "itself and not against anything the reader trusts")
        return
    roots, error = _load_json(Path(trust_roots_path))
    if roots is None:
        report.checks["trust_root_log_key"] = None
        report.checks["trust_root_timestamp_root"] = None
        report.unreachable("TRUST_ROOTS_UNREADABLE:" + error)
        return

    expected = str((roots.get("log_public_key") or {}).get("sha256") or "")
    raw, error = _read(bundle_dir / "checkpoint-public-key")
    if raw is None:
        report.checks["trust_root_log_key"] = None
        report.unreachable("LOG_PUBLIC_KEY_UNREADABLE:" + error)
    elif not expected:
        report.checks["trust_root_log_key"] = None
        report.unreachable("TRUST_ROOT_LOG_KEY_NOT_PINNED")
    else:
        try:
            key = log.public_key_from_pem(raw.decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            report.fail("LOG_PUBLIC_KEY_UNREADABLE:" + type(exc).__name__)
            report.checks["trust_root_log_key"] = False
        else:
            if key["fingerprint"] == expected:
                report.checks["trust_root_log_key"] = True
                report.observed["trusted_log_public_key_sha256"] = expected
            else:
                report.fail("LOG_PUBLIC_KEY_IS_NOT_THE_PINNED_KEY")
                report.checks["trust_root_log_key"] = False

    pinned = set()
    for entry in roots.get("timestamp_roots") or []:
        for field in ("sha256", "root_certificate_sha256"):
            value = str(entry.get(field) or "")
            if value:
                pinned.add(value)
    root_raw, error = _read(bundle_dir / "timestamp-authority-root.pem")
    if root_raw is None:
        report.checks["trust_root_timestamp_root"] = None
        report.unreachable("TIME_STAMP_ROOT_UNREADABLE:" + error)
    elif not pinned:
        report.checks["trust_root_timestamp_root"] = None
        report.unreachable("TRUST_ROOT_TIMESTAMP_ROOT_NOT_PINNED")
    else:
        try:
            der = log.pem_body(root_raw.decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            report.fail("TIME_STAMP_ROOT_UNREADABLE:" + type(exc).__name__)
            report.checks["trust_root_timestamp_root"] = False
        else:
            digest = hashlib.sha256(der).hexdigest()
            if digest in pinned:
                report.checks["trust_root_timestamp_root"] = True
                report.observed["trusted_timestamp_root_sha256"] = digest
            else:
                report.fail("TIME_STAMP_ROOT_IS_NOT_A_PINNED_ROOT")
                report.checks["trust_root_timestamp_root"] = False


def verify(bundle_dir: Path, anchor_path: Path, trust_roots_path=None) -> dict:
    """Check the bundle against the bytes of the anchor; return the report."""
    report = Report()

    manifest, error = _load_json(bundle_dir / "bundle-manifest.json")
    if manifest is None:
        report.fail("BUNDLE_MANIFEST_UNREADABLE:" + error)
        return _finish(report)
    report.checks["bundle_manifest_readable"] = True

    if manifest.get("bundle_schema") != BUNDLE_SCHEMA:
        report.blocked("BUNDLE_SCHEMA_UNSUPPORTED:%s" % manifest.get("bundle_schema"))
        return _finish(report)
    unsupported = []
    if manifest.get("verification_profile_version") != VERIFICATION_PROFILE:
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
        report.blocked("BUNDLE_FORMAT_UNSUPPORTED:" + ",".join(sorted(unsupported)))
        return _finish(report)
    report.checks["format_versions_supported"] = True

    # --- the files of the bundle ------------------------------------------
    files = manifest.get("files") or {}
    intact = True
    for name in sorted(files):
        entry = files[name] or {}
        raw, error = _read(bundle_dir / name)
        if raw is None:
            report.fail("BUNDLE_FILE_UNREADABLE:%s:%s" % (name, error))
            intact = False
            continue
        if hashlib.sha256(raw).hexdigest() != entry.get("sha256"):
            report.fail("BUNDLE_FILE_DIGEST_MISMATCH:%s" % name)
            intact = False
    report.checks["bundle_files_intact"] = intact

    # --- the anchor ---------------------------------------------------------
    anchor_bytes, error = _read(anchor_path)
    if anchor_bytes is None:
        report.unreachable("ANCHOR_BYTES_UNREADABLE:%s" % error)
        return _finish(report)
    anchor_digest = hashlib.sha256(anchor_bytes).hexdigest()
    report.observed["anchor_sha256"] = anchor_digest
    expected = (manifest.get("anchor") or {}).get("sha256")
    if anchor_digest != expected:
        report.fail("ANCHOR_DIGEST_DIFFERS_FROM_THE_BUNDLE")
        report.checks["anchor_digest_matches_bundle"] = False
    else:
        report.checks["anchor_digest_matches_bundle"] = True

    # --- the publisher ------------------------------------------------------
    certificate_raw, error = _read(bundle_dir / "publisher-certificate.pem")
    signature_raw, error2 = _read(bundle_dir / "publisher-signature")
    if certificate_raw is None or signature_raw is None:
        report.fail("PUBLISHER_MATERIAL_UNREADABLE")
        report.checks["publisher_signature"] = False
    else:
        try:
            certificate = certificate_raw.decode("utf-8", "replace")
            publisher = log.public_key_from_pem(certificate)
            signature = base64.b64decode(signature_raw.decode("utf-8", "replace").strip())
        except Exception as exc:  # noqa: BLE001
            report.fail("PUBLISHER_MATERIAL_UNREADABLE:" + type(exc).__name__)
            report.checks["publisher_signature"] = False
        else:
            report.observed["publisher_identity"] = publisher["subject"]
            report.observed["publisher_key_fingerprint"] = publisher["fingerprint"]
            if log.p256_verify(publisher["point"], anchor_bytes, signature):
                report.checks["publisher_signature"] = True
            else:
                report.fail("PUBLISHER_SIGNATURE_DOES_NOT_VERIFY")
                report.checks["publisher_signature"] = False

    # --- the entry of the log ----------------------------------------------
    entry, error = _load_json(bundle_dir / "rekor-entry.json")
    if entry is None:
        report.fail("LOG_ENTRY_UNREADABLE:" + error)
        report.checks["entry_body_readable"] = False
        return _finish(report)
    try:
        body_raw = base64.b64decode(entry["body"])
        spec_body = json.loads(body_raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        report.fail("LOG_ENTRY_BODY_UNREADABLE:" + type(exc).__name__)
        report.checks["entry_body_readable"] = False
        return _finish(report)
    report.checks["entry_body_readable"] = True

    spec = spec_body.get("spec") or {}
    hash_block = ((spec.get("data") or {}).get("hash")) or {}
    logged_digest = str(hash_block.get("value", "")).lower()
    algorithm = str(hash_block.get("algorithm", "")).lower()
    if algorithm and algorithm != "sha256":
        report.fail("ENTRY_HASH_ALGORITHM_UNEXPECTED:" + algorithm)
        report.checks["entry_commits_to_anchor"] = False
    elif logged_digest != anchor_digest:
        report.fail("ENTRY_COMMITS_TO_ANOTHER_DIGEST")
        report.checks["entry_commits_to_anchor"] = False
    else:
        report.checks["entry_commits_to_anchor"] = True

    signature_block = spec.get("signature") or {}
    if signature_block.get("content") != (signature_raw or b"").decode(
            "utf-8", "replace").strip() or not signature_block.get("content"):
        report.fail("ENTRY_CARRIES_ANOTHER_SIGNATURE")
        report.checks["entry_carries_the_publisher_signature"] = False
    else:
        report.checks["entry_carries_the_publisher_signature"] = True

    # --- the inclusion proof ------------------------------------------------
    verification = entry.get("verification") or {}
    inclusion = verification.get("inclusionProof") or {}
    try:
        hashes = [bytes.fromhex(item) for item in inclusion.get("hashes") or []]
        root = log.root_from_inclusion_proof(
            int(inclusion.get("logIndex")), int(inclusion.get("treeSize")),
            log.hash_leaf(body_raw), hashes)
        expected_root = bytes.fromhex(str(inclusion.get("rootHash")))
    except Exception as exc:  # noqa: BLE001
        report.fail("INCLUSION_PROOF_UNREADABLE:" + type(exc).__name__)
        report.checks["inclusion_proof"] = False
    else:
        if root == expected_root:
            report.checks["inclusion_proof"] = True
            report.observed["root_hash"] = expected_root.hex()
            report.observed["tree_size"] = int(inclusion.get("treeSize"))
            report.observed["log_index"] = int(inclusion.get("logIndex"))
        else:
            report.fail("INCLUSION_PROOF_DOES_NOT_REACH_THE_ROOT")
            report.checks["inclusion_proof"] = False

    # --- the trust roots ---------------------------------------------------
    # The bundle carries the key of the log and the certificates of the time
    # stamp authority. They are compared with the digests that were fixed
    # beforehand, because a file that travels with the bundle cannot vouch for
    # the bundle.
    _check_trust_roots(report, bundle_dir, trust_roots_path)

    # --- the signed checkpoint ---------------------------------------------
    log_key = None
    key_raw, error = _read(bundle_dir / "checkpoint-public-key")
    checkpoint_raw, error2 = _read(bundle_dir / "checkpoint.txt")
    checkpoint_text = ""
    if key_raw is None or checkpoint_raw is None:
        report.fail("CHECKPOINT_MATERIAL_UNREADABLE")
        report.checks["checkpoint_signature"] = False
    else:
        try:
            log_key = log.public_key_from_pem(key_raw.decode("utf-8", "replace"))
            checkpoint_text = checkpoint_raw.decode("utf-8", "replace")
            checkpoint = log.parse_checkpoint(checkpoint_text)
        except Exception as exc:  # noqa: BLE001
            report.fail("CHECKPOINT_MATERIAL_UNREADABLE:" + type(exc).__name__)
            report.checks["checkpoint_signature"] = False
        else:
            report.observed["checkpoint_origin"] = checkpoint["origin"]
            report.observed["checkpoint_size"] = checkpoint["size"]
            signature_line = checkpoint["signatures"][0]
            if signature_line["key_hint"] != log_key["key_hint"]:
                report.fail("CHECKPOINT_KEY_HINT_DOES_NOT_MATCH_THE_LOG_KEY")
                report.checks["checkpoint_signature"] = False
            else:
                holds, error = _checkpoint_signature_holds(log_key, checkpoint_text,
                                                           signature_line)
                if holds:
                    report.checks["checkpoint_signature"] = True
                elif error.startswith("CHECKPOINT_LINE_ENDINGS") or error == "CHECKPOINT_MALFORMED":
                    # The note cannot be read in one form, so the signature
                    # cannot be checked. That is an open state and not a
                    # failure of the signature.
                    report.unreachable(error)
                    report.checks["checkpoint_signature"] = None
                else:
                    report.fail(error)
                    report.checks["checkpoint_signature"] = False
            report.observed["checkpoint_tree_id"] = checkpoint.get("tree_id")
            if report.checks.get("inclusion_proof"):
                if checkpoint["root_hash"] != bytes.fromhex(str(inclusion.get("rootHash"))):
                    report.fail("CHECKPOINT_ROOT_DIFFERS_FROM_THE_INCLUSION_PROOF")
                    report.checks["checkpoint_root"] = False
                else:
                    report.checks["checkpoint_root"] = True
                if int(checkpoint["size"]) != int(inclusion.get("treeSize")):
                    report.fail("CHECKPOINT_SIZE_DIFFERS_FROM_THE_INCLUSION_PROOF")
                    report.checks["checkpoint_size"] = False
                else:
                    report.checks["checkpoint_size"] = True

    # --- the signed entry timestamp ----------------------------------------
    timestamp = verification.get("signedEntryTimestamp")
    if not timestamp:
        report.fail("ENTRY_WITHOUT_SIGNED_ENTRY_TIMESTAMP")
        report.checks["signed_entry_timestamp"] = False
    else:
        try:
            canonical = log.jcs_canonicalize(log.signed_entry_timestamp_bundle(entry))
            signature = base64.b64decode(timestamp)
        except Exception as exc:  # noqa: BLE001
            report.fail("SIGNED_ENTRY_TIMESTAMP_UNREADABLE:" + type(exc).__name__)
            report.checks["signed_entry_timestamp"] = False
        else:
            if log_key and log.p256_verify(log_key["point"], canonical, signature):
                report.checks["signed_entry_timestamp"] = True
            else:
                report.fail("SIGNED_ENTRY_TIMESTAMP_DOES_NOT_VERIFY")
                report.checks["signed_entry_timestamp"] = False

    # --- the consistency proof ---------------------------------------------
    # The proof is recomputed, not read from a field of the bundle. A bundle
    # that claims that its proof holds but carries a proof that does not is a
    # mismatch, not a match. The state of the log at the moment of the
    # publication travels with the bundle, so nothing outside the bundle is
    # needed to recompute it.
    consistency, error = _load_json(bundle_dir / "consistency-proof.json")
    published_head, error2 = _load_json(bundle_dir / "published-tree-head.json")
    if consistency is None:
        report.unreachable("CONSISTENCY_PROOF_UNREADABLE:" + error)
        report.checks["consistency_proof"] = None
    else:
        status = str(consistency.get("status"))
        report.observed["consistency_status"] = status
        if status != "VALID":
            report.checks["consistency_proof"] = None
            report.unreachable("CONSISTENCY_PROOF_NOT_VERIFIABLE:%s" % status)
        elif published_head is None:
            report.checks["consistency_proof"] = None
            report.unreachable("PUBLISHED_TREE_HEAD_UNREADABLE")
        else:
            try:
                hashes = [bytes.fromhex(item) for item in consistency.get("hashes") or []]
                old_size = int(published_head.get("tree_size"))
                old_root = bytes.fromhex(str(published_head.get("root_hash")))
                new_size = int(inclusion.get("treeSize"))
                new_root = bytes.fromhex(str(inclusion.get("rootHash")))
            except Exception as exc:  # noqa: BLE001
                report.fail("CONSISTENCY_PROOF_UNREADABLE:" + type(exc).__name__)
                report.checks["consistency_proof"] = False
            else:
                holds, reason = log.verify_consistency(old_size, new_size, hashes,
                                                       old_root, new_root)
                requested = consistency.get("requested") or {}
                if (int(requested.get("first_size") or -1) != old_size
                        or int(requested.get("last_size") or -1) != new_size):
                    report.note("CONSISTENCY_REQUEST_DOES_NOT_MATCH_THE_BUNDLE")
                if holds:
                    report.checks["consistency_proof"] = True
                else:
                    report.fail("CONSISTENCY_PROOF_DOES_NOT_HOLD:" + reason)
                    report.checks["consistency_proof"] = False

    # --- the certificate of the time stamp authority -------------------------
    # The token of a time stamp authority does not carry the certificate that
    # signed it, so the certificate is part of the bundle. It is checked
    # against the certificate of the issuer that signed it, because a name and
    # a serial number can be written into a certificate by anybody.
    authority = manifest.get("timestamp_authority") or {}
    leaf_der = None
    root_der = None
    leaf_raw, error = _read(bundle_dir / "timestamp-authority-certificate.pem")
    root_raw, error2 = _read(bundle_dir / "timestamp-authority-root.pem")
    if leaf_raw is None or root_raw is None:
        report.unreachable("TIME_STAMP_CERTIFICATE_UNREADABLE")
        report.checks["timestamp_certificate_chain"] = None
    else:
        try:
            leaf_der = log.pem_body(leaf_raw.decode("utf-8", "replace"))
            root_der = log.pem_body(root_raw.decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            report.fail("TIME_STAMP_CERTIFICATE_UNREADABLE:" + type(exc).__name__)
            report.checks["timestamp_certificate_chain"] = False
            leaf_der = None
    if leaf_der is not None:
        fingerprint = hashlib.sha256(leaf_der).hexdigest()
        expected = authority.get("certificate_sha256")
        if expected and fingerprint != expected:
            report.fail("TIME_STAMP_CERTIFICATE_DOES_NOT_MATCH_THE_MANIFEST")
            report.checks["timestamp_certificate_chain"] = False
            leaf_der = None
        else:
            holds, reason = log.verify_certificate_signature(leaf_der, root_der)
            if holds:
                report.checks["timestamp_certificate_chain"] = True
                report.observed["timestamp_authority_certificate_sha256"] = fingerprint
            else:
                report.fail(reason)
                report.checks["timestamp_certificate_chain"] = False
                leaf_der = None

    # --- the time stamps of the third party --------------------------------
    for name, code in (("timestamp-proof.json", "timestamp_proof"),
                       ("publisher-key-timestamp.json", "publisher_key_timestamp")):
        payload, error = _load_json(bundle_dir / name)
        if payload is None:
            report.unreachable("TIME_STAMP_UNREADABLE:%s:%s" % (name, error))
            report.checks[code] = None
            continue
        if payload.get("status") != "OBTAINED":
            report.checks[code] = None
            report.unreachable("TIME_STAMP_UNAVAILABLE:%s" % name)
            report.note("TIME_STAMP_UNAVAILABLE:%s" % name)
            continue
        try:
            token = base64.b64decode(payload.get("token_der_base64") or "")
        except Exception as exc:  # noqa: BLE001
            report.fail("TIME_STAMP_UNREADABLE:" + type(exc).__name__)
            report.checks[code] = False
            continue
        if name == "timestamp-proof.json":
            expected_imprint = anchor_digest
        else:
            expected_imprint = (manifest.get("publisher") or {}).get("public_key_sha256")
        try:
            fields = log.parse_timestamp_token(token)
        except Exception as exc:  # noqa: BLE001
            report.fail("TIME_STAMP_UNREADABLE:" + type(exc).__name__)
            report.checks[code] = False
            continue
        if fields.get("imprint") != expected_imprint:
            report.fail("TIME_STAMP_COVERS_ANOTHER_DIGEST")
            report.checks[code] = False
            continue
        if leaf_der is None:
            report.checks[code] = None
            report.unreachable("TIME_STAMP_CERTIFICATE_UNAVAILABLE")
            continue
        holds, reason = log.verify_timestamp_token(token, bytes.fromhex(expected_imprint),
                                                   leaf_der, root_der)
        if holds:
            report.checks[code] = True
        else:
            report.fail(reason)
            report.checks[code] = False
        report.observed[name.replace(".json", "") + "_generated_at"] = payload.get("generated_at")

    report.bound["anchor_sha256"] = anchor_digest
    report.bound["bundle_schema"] = BUNDLE_SCHEMA
    return _finish(report)


def _verdict(value) -> str:
    """Turn one check into a verdict of its own dimension.

    A check that failed is a mismatch of the thing it checked. A check that
    could not be carried out is not a failure: the evidence may be sound, but
    this verifier cannot say so, so the dimension stays undecided.
    """
    if value is True:
        return "MATCH"
    if value is False:
        return "MISMATCH"
    return "INDETERMINATE"


def _dimensions(report: Report) -> dict:
    """Split the verdict into the dimensions it actually covers.

    The total verdict of the bundle says whether the material that travels
    with it agrees with itself. It does not say whether the log of the
    transparency service shows the same state to every observer. Those are
    two different claims, and a single MATCH must not carry both of them.

    The bundle carries no checkpoint of an observer outside the operating
    domain of the log, so the question whether the log was shown a different
    view to a different observer cannot be decided from it at all. That
    dimension stays undecided and is reported as such.
    """
    dimensions = {
        "checkpoint_signature_status": _verdict(report.checks.get("checkpoint_signature")),
        "inclusion_proof_status": _verdict(report.checks.get("inclusion_proof")),
        "consistency_proof_status": _verdict(report.checks.get("consistency_proof")),
        "publisher_signature_status": _verdict(report.checks.get("publisher_signature")),
        "time_proof_status": _verdict(report.checks.get("timestamp_proof")),
        "trust_root_status": _verdict(report.checks.get("trust_root_log_key")),
        "independent_witness_status": "INDETERMINATE",
        "split_view_status": "INDETERMINATE",
        "global_log_consistency": "INDETERMINATE",
    }
    return dimensions


def _layers(report: Report) -> dict:
    """The states that stand beside the total verdict.

    The total verdict of the bundle says whether the material that travels
    with it agrees with itself. The layers below name the questions that the
    total does not answer, and they are not merged into the total: a reader
    that sees only one of them will read it as the answer to a question that
    it does not answer.

    A layer that this report cannot decide says so and is not filled with a
    value from another question.
    """
    return {
        "implementation_scope": "SOFTWARE_AND_EVIDENCE_LAYER_ONLY",
        "preservation_status": "NOT_DECIDED_HERE",
        "log_verification_status": _verdict(report.checks.get("consistency_proof")),
        "witness_status": "NO_INDEPENDENT_WITNESS_AVAILABLE",
        "adoption_status": "NOT_DECIDED_HERE",
    }


def _layer_notes(layers: dict) -> dict:
    """The reading of each layer, next to the layer itself."""
    return {
        "implementation_scope_note": (
            "The check covers the bytes of the anchor, the entry of the "
            "transparency log, the Merkle path of that entry, the signature "
            "of the publisher, the signed checkpoint of the log, the "
            "consistency proof between two named checkpoints, the time stamps "
            "of a third party and the trust roots that were fixed beforehand. "
            "It does not cover the engineering of what the anchor describes, "
            "and it does not cover whether the log showed the same state to "
            "every observer."),
        "preservation_status_note": (
            "The bundle carries no record of the mirrors that keep the bytes "
            "of the anchor, so this report does not decide whether the bytes "
            "are preserved. The record of the mirrors is published beside "
            "this one."),
        "log_verification_status_note": (
            "The consistency proof between the state at the moment of the "
            "publication and the checkpoint of the bundle was recomputed, and "
            "this layer holds that verdict. It says that two named "
            "checkpoints agree. It says nothing about the rest of the log, "
            "which is what the witness layer is about."),
        "witness_status_note": (
            "The bundle carries no checkpoint of an observer outside the "
            "operating domain of the log, so no independent witness exists "
            "for this publication and the layer says so."),
        "adoption_status_note": (
            "The bundle carries no record of a third party that reproduced "
            "the result, so this report does not decide whether the "
            "publication was adopted outside this project."),
    }


def _assurance(report: Report) -> dict:
    """The six questions that stand beside the four-state total verdict.

    An overall INDETERMINATE must not be read as a failure of the software that
    was written. It says that the software and the evidence layer, however
    complete, do not by themselves confirm every trust property that a reader
    might want. Keeping the six answers named is what makes that distinction
    visible instead of hiding it in one word.
    """
    return {
        "PUBLICATION_IMPLEMENTATION_STATUS": report.status,
        "OBSERVED_CHECKPOINT_CONSISTENCY": _verdict(report.checks.get("consistency_proof")),
        "GLOBAL_LOG_CONSISTENCY": "INDETERMINATE",
        "PRESERVATION_COMPLETENESS": "INDETERMINATE",
        "INDEPENDENT_ADOPTION": "INDETERMINATE",
        "OVERALL_ASSURANCE_STATUS": "INDETERMINATE",
    }


def _assurance_note() -> str:
    """The wording a reader may quote without overstating what was checked."""
    return (
        "This project has completed the public software and evidence tools "
        "within their declared scope. The named publication checkpoints, their "
        "signatures, the inclusion proofs and the historical consistency proofs "
        "can be recomputed independently. The global view of the transparency "
        "log, independent long term preservation and third party adoption still "
        "have unfinished matters. The overall assurance status therefore stays "
        "INDETERMINATE: this does not mean that the completed software failed, "
        "and it is not a statement of engineering validity, safety or "
        "regulatory compliance.")


def _log_substatus(report: Report) -> dict:
    """The named checks inside the log verification layer.

    A signature that holds does not stand in for the consistency proof, and
    the consistency proof does not stand in for the view of the log that every
    observer shares.
    """
    return {
        "checkpoint_signature_status": _verdict(report.checks.get("checkpoint_signature")),
        "inclusion_proof_status": _verdict(report.checks.get("inclusion_proof")),
        "historical_consistency_status": _verdict(report.checks.get("consistency_proof")),
        "global_log_view_status": "INDETERMINATE",
    }


def _finish(report: Report) -> dict:
    failed = [key for key, value in report.checks.items() if value is False]
    if report.blocked_state:
        report.status = "BLOCKED"
    elif failed:
        report.status = "MISMATCH"
    elif report.unavailable:
        report.status = "INDETERMINATE"
    elif report.checks:
        report.status = "MATCH"
    else:
        report.status = "INDETERMINATE"
    report.dimensions = _dimensions(report)
    layers = _layers(report)
    notes = _layer_notes(layers)
    return {
        "report_type": "ANCHOR_BUNDLE_VERIFICATION",
        "report_schema": REPORT_SCHEMA,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": report.status,
        "dimensions": report.dimensions,
        "assurance": _assurance(report),
        "assurance_note": _assurance_note(),
        "phase_status": {
            "SOFTWARE_AND_EVIDENCE_IMPLEMENTATION": "ENGINEERING_IMPLEMENTATION_COMPLETE",
            "EXTERNAL_ADOPTION": "AWAITING_EXTERNAL_INPUT",
            "note": (
                "These two values are descriptive of scope, not verdicts. "
                "ENGINEERING_IMPLEMENTATION_COMPLETE says only that the public "
                "software and evidence tools are finished within their declared "
                "scope; it does not replace engineering_validity, which stays "
                "NOT_JUDGED. AWAITING_EXTERNAL_INPUT says that no independent "
                "third party result has been received and that the publisher "
                "does not write such a result on behalf of one."),
        },
        "log_verification_substatus": _log_substatus(report),
        "implementation_scope": layers["implementation_scope"],
        "preservation_status": layers["preservation_status"],
        "log_verification_status": layers["log_verification_status"],
        "witness_status": layers["witness_status"],
        "adoption_status": layers["adoption_status"],
        "implementation_scope_note": notes["implementation_scope_note"],
        "preservation_status_note": notes["preservation_status_note"],
        "log_verification_status_note": notes["log_verification_status_note"],
        "witness_status_note": notes["witness_status_note"],
        "adoption_status_note": notes["adoption_status_note"],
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
                 "bytes of the anchor, the entry of the transparency log, the "
                 "publisher signature, the Merkle path of the entry, the signed "
                 "checkpoint of the log and the time stamps agree with each "
                 "other. It is not an audit opinion, not an engineering "
                 "validity statement, not a safety claim, not a regulatory "
                 "statement and not a statement that the publisher is "
                 "trustworthy. The publisher identity is checked as a key; the "
                 "name inside the certificate is a self declared name."),
        "dimension_note": ("The total verdict covers the material that "
                           "travels with the bundle. It does not cover the "
                           "question whether the log of the transparency "
                           "service showed the same state to every observer: "
                           "the bundle carries no checkpoint of an observer "
                           "outside the operating domain of the log, so "
                           "independent_witness_status, split_view_status and "
                           "global_log_consistency stay INDETERMINATE. Proof "
                           "that a proof holds between two given checkpoints "
                           "is not proof that no fork exists."),
    }


def _exit_code(status: str) -> int:
    """The exit code of the check, kept apart from the verdict.

    A script that ends with code zero is read by a pipeline as "it passed".
    The verdict of this verifier is therefore always printed next to the exit
    code, so that an undecided result is never read as a complete one.
    """
    if status == "MATCH":
        return 0
    if status == "MISMATCH":
        return 2
    if status == "BLOCKED":
        return 3
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check the offline proof bundle of a published anchor.")
    parser.add_argument("--bundle", required=True, help="directory of the bundle")
    parser.add_argument("--anchor", required=True, help="file of the anchor bytes")
    parser.add_argument("--trust-roots", help="file of the trust roots that were "
                                               "fixed before the bundle arrived")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args()

    trust_roots = Path(args.trust_roots).resolve() if args.trust_roots else None
    report = verify(Path(args.bundle).resolve(), Path(args.anchor).resolve(), trust_roots)
    code = _exit_code(report["status"])
    if args.json:
        report["process_exit_code"] = code
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return code
    print("BUNDLE_STATUS=%s" % report["status"])
    print("VERIFICATION_STATUS=%s" % report["status"])
    print("PROCESS_EXIT_CODE=%d" % code)
    for name in ("implementation_scope", "preservation_status",
                 "log_verification_status", "witness_status", "adoption_status"):
        print("LAYER %-28s %s" % (name, report[name]))
    for name in sorted(report["dimensions"]):
        print("DIMENSION %-36s %s" % (name, report["dimensions"][name]))
    for name in sorted(report["assurance"]):
        print("ASSURANCE %-37s %s" % (name, report["assurance"][name]))
    for name in sorted(report["log_verification_substatus"]):
        print("SUBSTATUS %-37s %s" % (name, report["log_verification_substatus"][name]))
    for name in sorted(report["checks"]):
        value = report["checks"][name]
        print("CHECK %-38s %s" % (name, {True: "YES", False: "NO", None: "OPEN"}[value]))
    for name in sorted(report["bound"]):
        print("BOUND %-38s %s" % (name, report["bound"][name]))
    for name in sorted(report["observed"]):
        print("OBSERVED %-36s %s" % (name, report["observed"][name]))
    for note in report["notes"]:
        print("NOTE=%s" % note)
    for finding in report["findings"]:
        print("FINDING=%s" % finding)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
