# -*- coding: utf-8 -*-
"""OVC-11A: build the offline proof bundle of a published anchor.

The publication record of OVC-10 is a pointer: it names the entry of the log,
the carrier and the publisher. A pointer is enough for a reader who has the
network. It is not enough for a reader who has to keep the evidence, and it
is not enough for a reader who has to compare a checkpoint of today with the
checkpoint of the day of the publication.

This tool writes the whole evidence out, so that a third party can check it
without the network and without trusting the publisher.

The bundle holds:

  anchor-digest.json        the digest and the size of the anchor bytes
  rekor-entry.json          the entry of the log, complete
  inclusion-proof.json      the Merkle path of the entry in the log
  checkpoint.txt            the signed checkpoint of the log, verbatim
  checkpoint-public-key     the public key of the log, verbatim
  publisher-certificate.pem the certificate of the publisher
  publisher-signature       the signature of the publisher over the anchor
  consistency-proof.json    the consistency proof of the log, if one verifies
  timestamp-proof.json      a time stamp of the anchor from a third party
  publisher-key-timestamp.json  a time stamp of the publisher key
  bundle-manifest.json      the digest of every file above, and the formats

The bytes of the anchor stay outside the archive that the anchor describes.
The bundle names them by digest, and a reader supplies them.

Modes:
  python tools/build_anchor_bundle.py --anchor <file> --cert <pem> --uuid <hex>
  python tools/build_anchor_bundle.py --anchor <file> --cert <pem> --uuid <hex> --dry-run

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
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "verify"))
import release_git  # noqa: E402
import transparency_log as log  # noqa: E402

BUNDLE_SCHEMA = "OV-ANCHOR-PUBLICATION-BUNDLE-1"
VERIFICATION_PROFILE = "OV-ANCHOR-VERIFICATION-PROFILE-1"
DEFAULT_LOG_BASE = "https://rekor.sigstore.dev"
DEFAULT_BUNDLE_REL = "reports/release/anchor-publication"
DEFAULT_RECORD_REL = "reports/release/anchor-publication.json"
DEFAULT_TIMESTAMP_AUTHORITY = "https://freetsa.org/tsr"
DEFAULT_TIMESTAMP_CERTIFICATE = "https://freetsa.org/files/tsa.crt"
DEFAULT_TIMESTAMP_ROOT = "https://freetsa.org/files/cacert.pem"

# The formats this tool knows how to read. A bundle that names anything else
# is not read with a guess; it is reported as unsupported.
LOG_API_GENERATION = "v1"
ENTRY_FORMAT_VERSION = "hashedrekord/v0.0.1"
CHECKPOINT_FORMAT_VERSION = "signed-note/v1"
TIMESTAMP_MECHANISM = "rfc3161"

BUNDLE_FILES = (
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


def _write_json(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                    encoding="utf-8")


def _iso_time(text):
    """The generation time of a token, as an ISO 8601 timestamp.

    The time in a token is written as fourteen digits that follow each other.
    The bundle writes it as a timestamp with the parts separated, so that it
    reads as a time and is not mistaken for a registration number.
    """
    if not text:
        return text
    raw = str(text).strip()
    if raw.endswith("Z"):
        raw = raw[:-1]
    if "." in raw:
        raw = raw.split(".", 1)[0]
    if len(raw) == 14 and raw.isdigit():
        return "%s-%s-%sT%s:%s:%sZ" % (raw[0:4], raw[4:6], raw[6:8], raw[8:10],
                                       raw[10:12], raw[12:14])
    return text


def _fetch_certificate(url: str):
    """Fetch a published certificate of a time stamp authority."""
    status, body = log.http_get(url)
    if status != 200:
        return None, "CERTIFICATE_UNREACHABLE:%d" % status
    try:
        blocks = log.pem_blocks(body.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        return None, "CERTIFICATE_UNREADABLE:%s" % type(exc).__name__
    for kind, der in blocks:
        if kind == "CERTIFICATE":
            return der, None
    return None, "CERTIFICATE_NOT_FOUND"


def _request_timestamp(authority: str, digest: bytes, leaf=None, root=None):
    """Ask a time stamp authority for a token over a digest and check it.

    The token is checked against the certificate of the authority before it is
    written out, so that a bundle never carries a token that does not verify.
    """
    status, body = log.http_post(authority, log.timestamp_request(digest),
                                  "application/timestamp-query")
    if status != 200:
        return None, "TIMESTAMP_AUTHORITY_REFUSED:%d" % status
    try:
        fields = log.parse_timestamp_token(body)
    except log.LogError as error:
        return None, str(error)
    if fields.get("imprint") != digest.hex():
        return None, "TIMESTAMP_IMPRINT_MISMATCH"
    record = {
        "mechanism": TIMESTAMP_MECHANISM,
        "authority": authority,
        "imprint_algorithm": "sha256",
        "imprint": digest.hex(),
        "generated_at": _iso_time(fields.get("generated_at")),
        "policy": fields.get("policy"),
        "token_der_base64": base64.b64encode(body).decode("ascii"),
    }
    if leaf is not None:
        holds, reason = log.verify_timestamp_token(body, digest, leaf, root)
        record["verification"] = {"holds": holds, "reason": reason}
        record["signer_certificate_sha256"] = hashlib.sha256(leaf).hexdigest()
        if not holds:
            record["status"] = "UNVERIFIED"
            return record, reason
    record["status"] = "OBTAINED"
    return record, None


def _consistency_attempt(log_base: str, first_size: int, last_size: int,
                         old_root: bytes | None, new_root: bytes | None):
    """Ask the log for a consistency proof and check it against the old root."""
    status, hashes = log.fetch_consistency_proof(log_base, first_size, last_size)
    record = {
        "requested": {"first_size": first_size, "last_size": last_size},
        "source": "%s/api/v1/log/proof" % log_base.rstrip("/"),
        "hashes": [],
        "status": "NOT_REQUESTED",
        "note": ("The proof of consistency between two tree states is the piece "
                 "of evidence that tells an append only log apart from a log "
                 "that was rewritten. It is asked for and it is checked, and "
                 "when it cannot be checked the state is left open rather than "
                 "assumed."),
    }
    if status != 200:
        record["status"] = "UNAVAILABLE"
        record["note"] = "The log did not return a proof: HTTP %d." % status
        return record
    if not hashes:
        record["status"] = "EMPTY"
        return record
    record["hashes"] = hashes
    if old_root is None or new_root is None:
        record["status"] = "NO_ROOT_TO_CHECK_AGAINST"
        return record
    holds, reason = log.verify_consistency(first_size, last_size,
                                           [bytes.fromhex(h) for h in hashes],
                                           old_root, new_root)
    record["verification"] = {"holds": holds, "reason": reason}
    record["status"] = "VALID" if holds else "NOT_VERIFIABLE"
    if not holds:
        record["note"] = ("The proof the log returned could not be checked "
                           "against the published tree state, so it is not "
                           "used as evidence. The state of the log between the "
                           "two checkpoints stays open.")
    return record


def build(anchor_path: Path, cert_path: Path, entry_uuid: str, log_base: str,
          bundle_dir: Path, record_path: Path, timestamp_authority: str,
          timestamp_certificate_url: str = DEFAULT_TIMESTAMP_CERTIFICATE,
          timestamp_root_url: str = DEFAULT_TIMESTAMP_ROOT,
          dry_run: bool = False) -> dict:
    anchor_bytes = anchor_path.read_bytes()
    anchor_digest = hashlib.sha256(anchor_bytes).hexdigest()
    certificate_pem = cert_path.read_text(encoding="utf-8")
    publisher_key = log.public_key_from_pem(certificate_pem)
    spki_der = log.certificate_public_key(log.pem_body(certificate_pem))[0]
    key_digest = hashlib.sha256(spki_der).hexdigest()

    record = json.loads(record_path.read_text(encoding="utf-8"))
    signature_b64 = (record.get("publisher") or {}).get("signature")
    if not signature_b64:
        raise RuntimeError("PUBLICATION_RECORD_WITHOUT_SIGNATURE")
    signature = base64.b64decode(signature_b64)

    if dry_run:
        return {"dry_run": True, "anchor_sha256": anchor_digest}

    status, body = log.http_get("%s/api/v1/log/entries/%s" % (log_base.rstrip("/"), entry_uuid))
    if status != 200:
        raise RuntimeError("LOG_ENTRY_UNREACHABLE:%d" % status)
    entry_map = json.loads(body.decode("utf-8", "replace"))
    entry = entry_map.get(entry_uuid)
    if entry is None and isinstance(entry_map, dict) and entry_map:
        entry = list(entry_map.values())[0]
    if not isinstance(entry, dict):
        raise RuntimeError("LOG_ENTRY_UNREADABLE")
    verification = entry.get("verification") or {}
    inclusion = verification.get("inclusionProof") or {}
    checkpoint = inclusion.get("checkpoint") or ""
    if not checkpoint:
        raise RuntimeError("LOG_ENTRY_WITHOUT_CHECKPOINT")

    status, key_body = log.http_get("%s/api/v1/log/publicKey" % log_base.rstrip("/"))
    if status != 200:
        raise RuntimeError("LOG_PUBLIC_KEY_UNREACHABLE:%d" % status)
    key_text = key_body.decode("utf-8", "replace").strip()
    if key_text.startswith('"'):
        key_text = json.loads(key_text)

    bundle_dir.mkdir(parents=True, exist_ok=True)
    _write_json(bundle_dir / "anchor-digest.json", {
        "anchor_schema": "OV-EXTERNAL-ANCHOR-2",
        "sha256": anchor_digest,
        "size_bytes": len(anchor_bytes),
        "carrier": (record.get("anchor") or {}).get("carrier"),
        "note": ("The bytes of the anchor are not part of this bundle. They "
                 "live in the archive that the anchor describes, and a reader "
                 "supplies them and checks their digest against this file."),
    })
    _write_json(bundle_dir / "rekor-entry.json", entry)
    _write_json(bundle_dir / "inclusion-proof.json", {
        "hashes": inclusion.get("hashes") or [],
        "log_index": inclusion.get("logIndex"),
        "tree_size": inclusion.get("treeSize"),
        "root_hash": inclusion.get("rootHash"),
        "checkpoint": checkpoint,
        "note": ("The Merkle path of the entry in the tree of the log. The "
                 "leaf is the hash of the canonical body of the entry, and the "
                 "root is the root of the tree of that size."),
    })
    (bundle_dir / "checkpoint.txt").write_text(checkpoint, encoding="utf-8")
    (bundle_dir / "checkpoint-public-key").write_text(key_text + "\n", encoding="utf-8")
    (bundle_dir / "publisher-certificate.pem").write_text(certificate_pem, encoding="utf-8")
    (bundle_dir / "publisher-signature").write_text(signature_b64 + "\n", encoding="utf-8")

    published_tree = record.get("tree_head_at_publication") or {}
    old_root_hex = published_tree.get("root_hash")
    old_size = published_tree.get("tree_size")
    old_root = bytes.fromhex(old_root_hex) if old_root_hex else None
    new_root = bytes.fromhex(str(inclusion.get("rootHash"))) if inclusion.get("rootHash") else None
    consistency = _consistency_attempt(log_base, int(old_size or 0),
                                       int(inclusion.get("treeSize") or 0),
                                       old_root, new_root)
    _write_json(bundle_dir / "consistency-proof.json", consistency)

    # The state of the log at the moment of the publication travels with the
    # bundle, so that a reader can recompute the consistency proof without
    # anything outside the bundle.
    _write_json(bundle_dir / "published-tree-head.json", {
        "tree_size": published_tree.get("tree_size"),
        "root_hash": published_tree.get("root_hash"),
        "checkpoint_sha256": published_tree.get("checkpoint_sha256"),
        "published_at": record.get("published_at"),
        "note": ("The state of the log at the moment of the publication. The "
                 "consistency proof of the bundle connects this state to the "
                 "state of the checkpoint that the bundle carries, so a reader "
                 "can recompute it and see whether the log only grew. The "
                 "signed checkpoint of that moment is not part of the bundle: "
                 "a transparency log publishes the state it holds at the "
                 "moment of the request and keeps the earlier states behind a "
                 "consistency proof rather than as signed text."),
    })

    # --- the certificate of the time stamp authority -------------------------
    # The token of a time stamp authority does not carry the certificate that
    # signed it, so the certificate is fetched from the authority and written
    # into the bundle. A reader can then check the token without the network.
    leaf_der, leaf_reason = _fetch_certificate(timestamp_certificate_url)
    root_der, root_reason = _fetch_certificate(timestamp_root_url)
    if leaf_der is None or root_der is None:
        leaf_der = None
        root_der = None
        authority_note = ("The certificate of the time stamp authority could "
                          "not be obtained (%s / %s), so the token of the "
                          "authority cannot be checked offline and the time "
                          "proof stays open." % (leaf_reason, root_reason))
    else:
        chain_holds, chain_reason = log.verify_certificate_signature(leaf_der, root_der)
        if not chain_holds:
            leaf_der = None
            root_der = None
            authority_note = ("The certificate of the time stamp authority is "
                              "not signed by the certificate of the issuer (%s), "
                              "so the time proof stays open." % chain_reason)
        else:
            authority_note = ("The token of the authority is checked against "
                              "the certificate of the authority and against "
                              "the certificate of the issuer that signed it.")
    if leaf_der is not None:
        (bundle_dir / "timestamp-authority-certificate.pem").write_text(
            log.pem_text(leaf_der), encoding="utf-8")
        (bundle_dir / "timestamp-authority-root.pem").write_text(
            log.pem_text(root_der), encoding="utf-8")

    timestamp, reason = _request_timestamp(timestamp_authority,
                                           hashlib.sha256(anchor_bytes).digest(),
                                           leaf_der, root_der)
    if timestamp is None:
        _write_json(bundle_dir / "timestamp-proof.json", {
            "mechanism": TIMESTAMP_MECHANISM,
            "authority": timestamp_authority,
            "status": "UNAVAILABLE",
            "reason": reason,
            "note": ("A time stamp from an authority outside the publisher and "
                     "outside the log is a witness of time that neither of them "
                     "can move. When it cannot be obtained the bundle says so."),
        })
    else:
        _write_json(bundle_dir / "timestamp-proof.json", timestamp)

    key_timestamp, key_reason = _request_timestamp(timestamp_authority,
                                                   bytes.fromhex(key_digest),
                                                   leaf_der, root_der)
    if key_timestamp is None:
        _write_json(bundle_dir / "publisher-key-timestamp.json", {
            "mechanism": TIMESTAMP_MECHANISM,
            "authority": timestamp_authority,
            "status": "UNAVAILABLE",
            "reason": key_reason,
            "imprint": key_digest,
        })
    else:
        key_timestamp["imprint"] = key_digest
        _write_json(bundle_dir / "publisher-key-timestamp.json", key_timestamp)

    files = {}
    for name in BUNDLE_FILES:
        path = bundle_dir / name
        if not path.is_file():
            raise RuntimeError("BUNDLE_FILE_MISSING:%s" % name)
        raw = path.read_bytes()
        files[name] = {"sha256": hashlib.sha256(raw).hexdigest(),
                       "size_bytes": len(raw)}
    manifest = {
        "bundle_schema": BUNDLE_SCHEMA,
        "bundle_version": "1.0.0",
        "verification_profile_version": VERIFICATION_PROFILE,
        "log_api_generation": LOG_API_GENERATION,
        "entry_format_version": ENTRY_FORMAT_VERSION,
        "checkpoint_format_version": CHECKPOINT_FORMAT_VERSION,
        "timestamp_mechanism": TIMESTAMP_MECHANISM,
        "timestamp_authority": {
            "name": "freetsa",
            "timestamp_endpoint": timestamp_authority,
            "certificate_url": timestamp_certificate_url,
            "root_certificate_url": timestamp_root_url,
            "certificate_sha256": hashlib.sha256(leaf_der).hexdigest() if leaf_der else None,
            "root_certificate_sha256": hashlib.sha256(root_der).hexdigest() if root_der else None,
            "certificate_chain_verified": bool(leaf_der is not None),
            "note": authority_note,
            "independent_authorities": 1,
            "limitation": ("The time proof of this bundle is the witness of one "
                           "time stamp authority. A second authority in another "
                           "management trust domain is not part of the bundle, "
                           "so the time proof has one witness and not two."),
        },
        "anchor": {"sha256": anchor_digest, "size_bytes": len(anchor_bytes)},
        "publisher": {
            "identity": publisher_key["subject"],
            "public_key_kind": publisher_key["kind"],
            "public_key_fingerprint": publisher_key["fingerprint"],
            "public_key_sha256": key_digest,
            "signature_algorithm": "ecdsa-p256-sha256",
            "signature_scope": "anchor-bytes",
        },
        "transparency_log": {
            "name": "sigstore-rekor",
            "base_url": log_base.rstrip("/"),
            "entry_uuid": entry_uuid,
            "entry_url": "%s/api/v1/log/entries/%s" % (log_base.rstrip("/"), entry_uuid),
            "log_id": entry.get("logID"),
            "integrated_time": entry.get("integratedTime"),
            "integrated_time_utc": datetime.fromtimestamp(
                int(entry.get("integratedTime")), timezone.utc).isoformat(),
            "log_public_key_sha256": log.public_key_from_pem(key_text)["fingerprint"]
            if isinstance(key_text, str) else None,
        },
        "files": files,
        "note": ("This bundle is the evidence of one publication. It is read "
                 "without the network: the digest of every file is checked, "
                 "the signature of the publisher is checked over the bytes of "
                 "the anchor, the Merkle path of the entry is checked against "
                 "the signed checkpoint of the log, and the checkpoint is "
                 "checked against the key of the log. The bundle states "
                 "nothing about engineering validity, physical safety, "
                 "regulatory compliance and states nothing about the "
                 "trustworthiness of the publisher."),
    }
    _write_json(bundle_dir / "bundle-manifest.json", manifest)
    return {
        "bundle_dir": str(bundle_dir),
        "anchor_sha256": anchor_digest,
        "consistency_status": consistency.get("status"),
        "timestamp_status": (timestamp or {}).get("status", "UNAVAILABLE"),
        "publisher_key_timestamp_status": (key_timestamp or {}).get("status", "UNAVAILABLE"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build the offline proof bundle of a published anchor.")
    parser.add_argument("--anchor", required=True, help="external anchor JSON file")
    parser.add_argument("--cert", required=True,
                        help="PEM certificate of the publisher public key")
    parser.add_argument("--uuid", required=True, help="entry identifier of the log")
    parser.add_argument("--log-base-url", default=DEFAULT_LOG_BASE)
    parser.add_argument("--timestamp-authority", default=DEFAULT_TIMESTAMP_AUTHORITY)
    parser.add_argument("--timestamp-certificate", default=DEFAULT_TIMESTAMP_CERTIFICATE,
                        help="URL of the certificate of the time stamp authority")
    parser.add_argument("--timestamp-root", default=DEFAULT_TIMESTAMP_ROOT,
                        help="URL of the certificate of the issuer of the authority")
    parser.add_argument("--bundle", help="output directory of the bundle")
    parser.add_argument("--record", help="publication record of OVC-10")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    bundle_dir = Path(args.bundle) if args.bundle else (release_git.BASE / DEFAULT_BUNDLE_REL)
    record_path = Path(args.record) if args.record else (release_git.BASE / DEFAULT_RECORD_REL)
    try:
        result = build(Path(args.anchor).resolve(), Path(args.cert).resolve(), args.uuid,
                       args.log_base_url, bundle_dir, record_path,
                       args.timestamp_authority, args.timestamp_certificate,
                       args.timestamp_root, args.dry_run)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("BUNDLE=BLOCKED")
        print("FAILURE=%s:%s" % (type(exc).__name__, exc))
        return 3
    print("BUNDLE=MATCH")
    for key in sorted(result):
        print("%s=%s" % (key.upper(), result[key]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
