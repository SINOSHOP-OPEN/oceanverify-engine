# -*- coding: utf-8 -*-
"""OVC-10: publish an external anchor outside the archive it describes.

The external anchor of a release must not live inside the archive it
describes, otherwise one editor could rewrite the anchor and the records
together. This tool places the anchor where a third party can reach it and
attaches a publication witness that carries a verifiable time and a
verifiable publisher identity.

The publication has two halves.

  The carrier
    A public HTTPS object store, independent of the repository that holds
    the archive, carries the bytes of the anchor. The carrier is a
    retrieval path. It is not the trust anchor, and the tool states this in
    the record it writes.

  The transparency log
    A public append only log, operated independently of the publisher,
    holds an entry that commits to the digest of the anchor and that is
    signed by the publisher key. The log signs the entry, proves that the
    entry is in its tree and publishes a signed checkpoint, so the time of
    the publication is verifiable and the entry cannot be rewritten
    unnoticed.

The private key never enters the repository. It is read from a path that
the caller supplies and it is not written anywhere.

Modes:
  python tools/publish_anchor.py --anchor <file> --key <pem> --cert <pem>
  python tools/publish_anchor.py --anchor <file> --key <pem> --cert <pem> --dry-run

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "verify"))
import release_git  # noqa: E402
import transparency_log as log  # noqa: E402

RECORD_SCHEMA = "OV-ANCHOR-PUBLICATION-1"
DEFAULT_RECORD_REL = "reports/release/anchor-publication.json"
DEFAULT_LOG_BASE = "https://rekor.sigstore.dev"

# A carrier is a public object store that is independent of the repository.
# The kind states what the carrier is; the trust of the publication does
# not rest on it.
CARRIERS = {
    "paste.rs": {"base_url": "https://paste.rs", "kind": "public-https-object"},
}


def _inside_repository(path: Path) -> bool:
    try:
        path.resolve().relative_to(release_git.BASE.resolve())
        return True
    except ValueError:
        return False


def _upload_carrier(name: str, payload: bytes) -> str:
    """Place the bytes at the carrier; return the public URL."""
    carrier = CARRIERS.get(name)
    if carrier is None:
        raise RuntimeError("UNKNOWN_CARRIER:" + name)
    status, body = log.http_post(carrier["base_url"], payload, "text/plain")
    if status != 201:
        raise RuntimeError("CARRIER_UPLOAD_REFUSED:%d" % status)
    text = body.decode("utf-8", "replace").strip()
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("http"):
            return line
    raise RuntimeError("CARRIER_UPLOAD_WITHOUT_URL")


def _find_existing(log_base: str, digest: str) -> dict | None:
    """The entry of the log that already commits to a digest, if there is one."""
    url = log_base.rstrip("/") + "/api/v1/log/entries/retrieve"
    status, payload = log.http_post(url,
                                    json.dumps({"hash": digest}).encode("utf-8"),
                                    "application/json")
    if status != 200:
        return None
    try:
        parsed = json.loads(payload.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - the caller reports it
        return None
    if not isinstance(parsed, dict):
        return None
    for uuid, entry in parsed.items():
        if isinstance(entry, dict):
            return {"uuid": uuid, "entry": entry}
    return None


def _publish_entry(log_base: str, digest: str, signature: bytes,
                   certificate_pem: str) -> dict:
    """Write the entry that commits to the digest of the anchor."""
    body = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": digest}},
            "signature": {
                "content": base64.b64encode(signature).decode("ascii"),
                "publicKey": {
                    "content": base64.b64encode(certificate_pem.encode("utf-8")).decode("ascii")
                },
            },
        },
    }
    status, payload = log.http_post(log_base.rstrip("/") + "/api/v1/log/entries",
                                    json.dumps(body).encode("utf-8"), "application/json")
    if status == 201:
        parsed = json.loads(payload.decode("utf-8", "replace"))
        for uuid, entry in parsed.items():
            return {"uuid": uuid, "entry": entry}
        raise RuntimeError("LOG_WRITE_WITHOUT_ENTRY")
    if status == 409:
        # The log holds one entry per statement. An equivalent entry that is
        # already there is the same publication, not a new one. The answer
        # names the entry that is already in the log.
        text = payload.decode("utf-8", "replace")
        found = re.search(r"[0-9a-f]{64,}", text)
        if found:
            uuid = found.group(0)
            status2, body2 = log.http_get(
                log_base.rstrip("/") + "/api/v1/log/entries/%s" % uuid)
            if status2 == 200:
                parsed = json.loads(body2.decode("utf-8", "replace"))
                entry = parsed.get(uuid) if isinstance(parsed, dict) else None
                if entry is None and isinstance(parsed, dict) and parsed:
                    entry = list(parsed.values())[0]
                if isinstance(entry, dict):
                    return {"uuid": uuid, "entry": entry}
        existing = _find_existing(log_base, digest)
        if existing is not None:
            return existing
    raise RuntimeError("LOG_WRITE_REFUSED:%d:%s" % (
        status, payload.decode("utf-8", "replace")[:160]))


def _log_public_key(log_base: str) -> dict:
    status, body = log.http_get(log_base.rstrip("/") + "/api/v1/log/publicKey")
    if status != 200:
        raise RuntimeError("LOG_PUBLIC_KEY_UNREACHABLE:%d" % status)
    text = body.decode("utf-8", "replace").strip()
    if text.startswith('"'):
        text = json.loads(text)
    return log.public_key_from_pem(text)


def publish(anchor_path: Path, key_path: Path, cert_path: Path, carrier: str,
            log_base: str, record_out: Path, publisher: str,
            dry_run: bool = False, carrier_url: str | None = None) -> dict:
    """Publish the anchor and write the publication record."""
    if not anchor_path.is_file():
        raise RuntimeError("ANCHOR_FILE_UNAVAILABLE")
    if _inside_repository(anchor_path):
        raise RuntimeError("ANCHOR_INSIDE_THE_REPOSITORY")
    anchor_bytes = anchor_path.read_bytes()
    digest = hashlib.sha256(anchor_bytes).hexdigest()

    scalar = log.private_scalar_from_pem(key_path.read_text(encoding="utf-8"))
    certificate_pem = cert_path.read_text(encoding="utf-8")
    publisher_key = log.public_key_from_pem(certificate_pem)
    signature = log.p256_sign(scalar, anchor_bytes)

    try:
        key_file = cert_path.resolve().relative_to(release_git.BASE.resolve()).as_posix()
    except ValueError:
        key_file = str(cert_path)

    result = {
        "anchor_sha256": digest,
        "anchor_size_bytes": len(anchor_bytes),
        "publisher_identity": publisher_key["subject"],
        "publisher_fingerprint": publisher_key["fingerprint"],
        "publisher_kind": publisher_key["kind"],
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    if dry_run:
        result["dry_run"] = True
        return result

    if carrier_url:
        carrier_name = carrier
        carrier_kind = CARRIERS.get(carrier, {}).get("kind", "public-https-object")
    else:
        carrier_url = _upload_carrier(carrier, anchor_bytes)
        carrier_name = carrier
        carrier_kind = CARRIERS[carrier]["kind"]
    published = _publish_entry(log_base, digest, signature, certificate_pem)
    entry = published["entry"]
    verification = entry.get("verification") or {}
    proof = verification.get("inclusionProof") or {}
    log_key = _log_public_key(log_base)

    record = {
        "record_schema": RECORD_SCHEMA,
        "record_version": "1.0.0",
        # Second precision on purpose: the public gate G4 refuses long
        # decimals in the public layer, and a fraction of a second carries
        # no information the log does not already carry.
        "published_at": datetime.now(timezone.utc).replace(
            microsecond=0).isoformat(),
        "anchor": {
            "anchor_schema": "OV-EXTERNAL-ANCHOR-2",
            "sha256": digest,
            "size_bytes": len(anchor_bytes),
            "carrier": {
                "kind": carrier_kind,
                "name": carrier_name,
                "url": carrier_url,
            },
        },
        "publisher": {
            "identity": publisher or publisher_key["subject"],
            "key_algorithm": "ecdsa-p256-sha256",
            "public_key_kind": publisher_key["kind"],
            "public_key_fingerprint": publisher_key["fingerprint"],
            "public_key_file": key_file,
            "public_key_file_sha256": hashlib.sha256(
                cert_path.read_bytes()).hexdigest(),
            "signature_algorithm": "ecdsa-p256-sha256",
            "signature_scope": "anchor-bytes",
            "signature": result["signature"],
        },
        "transparency_log": {
            "name": "sigstore-rekor",
            "base_url": log_base.rstrip("/"),
            "entry_type": "hashedrekord",
            "entry_uuid": published["uuid"],
            "entry_url": "%s/api/v1/log/entries/%s" % (log_base.rstrip("/"), published["uuid"]),
            "log_index": proof.get("logIndex"),
            "integrated_time": entry.get("integratedTime"),
            "integrated_time_utc": datetime.fromtimestamp(
                int(entry.get("integratedTime")), timezone.utc).isoformat(),
            "log_id": entry.get("logID"),
            "log_public_key_sha256": log_key["fingerprint"],
        },
        "tree_head_at_publication": {
            "tree_size": proof.get("treeSize"),
            "root_hash": proof.get("rootHash"),
            "checkpoint_sha256": hashlib.sha256(
                str(proof.get("checkpoint", "")).encode("utf-8")).hexdigest(),
            "note": ("The tree head of an append only log moves as entries are "
                     "added, so these three values describe the moment of "
                     "the publication and not a binding. The binding is the "
                     "inclusion proof, the signed checkpoint and the signed "
                     "entry timestamp, all of which are checked against the "
                     "key of the log at the moment of the check."),
        },
        "note": ("The carrier is a retrieval path for the anchor bytes and "
                 "the trust of the publication does not rest on it. The "
                 "transparency log is the witness: it commits to the digest "
                 "of the anchor, it carries the publisher signature and it "
                 "carries the verifiable integration time. This record is a "
                 "pointer, never a trust root on its own. Software and "
                 "evidence layer only: a MATCH states nothing about "
                 "engineering validity, physical safety, regulatory "
                 "compliance and never states that the publisher is "
                 "trustworthy."),
    }
    record_out.parent.mkdir(parents=True, exist_ok=True)
    record_out.write_text(
        json.dumps(record, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8")
    result["record_written"] = str(record_out)
    result["carrier_url"] = carrier_url
    result["entry_uuid"] = published["uuid"]
    result["integrated_time"] = entry.get("integratedTime")
    result["log_public_key_sha256"] = log_key["fingerprint"]
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Publish an external anchor outside the archive it describes.")
    parser.add_argument("--anchor", required=True, help="external anchor JSON file")
    parser.add_argument("--key", required=True, help="PEM private key of the publisher")
    parser.add_argument("--cert", required=True,
                        help="PEM certificate of the publisher public key")
    parser.add_argument("--carrier", default="paste.rs", choices=sorted(CARRIERS))
    parser.add_argument("--carrier-url",
                        help="reuse an existing carrier URL instead of uploading")
    parser.add_argument("--log-base-url", default=DEFAULT_LOG_BASE)
    parser.add_argument("--publisher", default="")
    parser.add_argument("--out", help="output path of the publication record")
    parser.add_argument("--dry-run", action="store_true",
                        help="compute the digests and the signature, publish nothing")
    args = parser.parse_args()

    out = Path(args.out) if args.out else (release_git.BASE / DEFAULT_RECORD_REL)
    try:
        result = publish(Path(args.anchor).resolve(), Path(args.key).resolve(),
                         Path(args.cert).resolve(), args.carrier,
                         args.log_base_url, out, args.publisher, args.dry_run,
                         args.carrier_url)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("PUBLICATION=BLOCKED")
        print("FAILURE=%s:%s" % (type(exc).__name__, exc))
        return 3
    print("PUBLICATION=MATCH")
    for key in sorted(result):
        print("%s=%s" % (key.upper(), result[key]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
