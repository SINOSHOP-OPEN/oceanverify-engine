# -*- coding: utf-8 -*-
"""OVC-10: internal check of the public anchor publication record.

The publication record names where the external anchor was placed, which
publisher signed it and which entry of which transparency log witnesses the
publication. This check confirms that the record is well formed, that the
published public key of the publisher is the one the record names, and that
the publisher signature really covers the digest of the anchor.

The check is offline by default: it needs the record and the published public
key, and it touches no network. The remote half, which fetches the entry from
the log and verifies the inclusion proof, the signed checkpoint and the
signed entry timestamp, is run by the third-party entry point of the public
bundle and can be invoked here with --online.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only. A MATCH states that the record, the
published public key and the publisher signature agree with each other. It
says nothing about engineering validity, physical safety, regulatory
compliance and nothing about the trustworthiness of the publisher.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "verify"))
import transparency_log as log  # noqa: E402

RECORD_REL = "reports/release/anchor-publication.json"
PUBLIC_KEY_REL = "reports/release/anchor-publisher-public.pem"
RECORD_SCHEMA = "OV-ANCHOR-PUBLICATION-1"

# The carrier has to be independent of the repositories that hold the archive.
# A carrier on one of these hosts would put the anchor back under the control
# of the party that publishes the archive.
REPOSITORY_HOSTS = ("github.com", "gist.github.com", "raw.githubusercontent.com",
                    "objects.githubusercontent.com", "gitee.com", "gitcode.com")

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _host(url: str) -> str:
    match = re.match(r"^https://([^/:]+)", url or "")
    return match.group(1).lower() if match else ""


def check_offline(record_path: Path, key_path: Path) -> tuple:
    """The local consistency of the record; return (status, findings)."""
    findings = []
    if not record_path.is_file():
        return "BLOCKED", ["PUBLICATION_RECORD_MISSING:" + RECORD_REL]
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return "BLOCKED", ["PUBLICATION_RECORD_UNPARSEABLE:" + type(exc).__name__]
    if not isinstance(record, dict):
        return "BLOCKED", ["PUBLICATION_RECORD_NOT_AN_OBJECT"]

    schema = str(record.get("record_schema", ""))
    if schema != RECORD_SCHEMA:
        findings.append("PUBLICATION_RECORD_SCHEMA_UNEXPECTED:" + schema)

    anchor = record.get("anchor") or {}
    publisher = record.get("publisher") or {}
    transparency = record.get("transparency_log") or {}

    digest = str(anchor.get("sha256", ""))
    if not HEX64.match(digest):
        findings.append("ANCHOR_DIGEST_MALFORMED")

    carrier = anchor.get("carrier") or {}
    url = str(carrier.get("url", ""))
    host = _host(url)
    if not url.startswith("https://"):
        findings.append("CARRIER_URL_NOT_HTTPS")
    if not host:
        findings.append("CARRIER_HOST_UNREADABLE")
    elif host in REPOSITORY_HOSTS:
        findings.append("CARRIER_IS_A_REPOSITORY_HOST:" + host)

    if not key_path.is_file():
        findings.append("PUBLISHER_PUBLIC_KEY_MISSING:" + PUBLIC_KEY_REL)
        return ("INDETERMINATE" if not findings else "MISMATCH"), findings
    try:
        key = log.public_key_from_pem(key_path.read_text(encoding="utf-8"))
    except log.LogError as exc:
        findings.append("PUBLISHER_PUBLIC_KEY_UNREADABLE:" + str(exc))
        return "BLOCKED", findings

    wanted_file = str(publisher.get("public_key_file_sha256", ""))
    if wanted_file:
        actual_file = _sha_file(key_path)
        if wanted_file != actual_file:
            findings.append("PUBLISHER_PUBLIC_KEY_FILE_DIGEST_MISMATCH")
    wanted_print = str(publisher.get("public_key_fingerprint", ""))
    if wanted_print and wanted_print != key["fingerprint"]:
        findings.append("PUBLISHER_PUBLIC_KEY_FINGERPRINT_MISMATCH")

    signature = publisher.get("signature")
    if not signature:
        findings.append("PUBLISHER_SIGNATURE_MISSING")
    elif not HEX64.match(digest):
        findings.append("PUBLISHER_SIGNATURE_WITHOUT_A_DIGEST")
    else:
        import base64
        try:
            raw = base64.b64decode(signature)
        except Exception as exc:  # noqa: BLE001
            findings.append("PUBLISHER_SIGNATURE_UNREADABLE:" + type(exc).__name__)
        else:
            if log.p256_verify_digest(key["point"], bytes.fromhex(digest), raw):
                findings.append("PUBLISHER_SIGNATURE_VERIFIES")
            else:
                findings.append("PUBLISHER_SIGNATURE_DOES_NOT_VERIFY")

    if not str(transparency.get("entry_uuid", "")):
        findings.append("LOG_ENTRY_UUID_MISSING")
    if not HEX64.match(str(transparency.get("log_public_key_sha256", ""))):
        findings.append("LOG_PUBLIC_KEY_FINGERPRINT_MALFORMED")

    failures = [f for f in findings if not f.endswith("VERIFIES")]
    if failures:
        return "MISMATCH", findings
    return "MATCH", findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-10 internal check of the anchor publication record.")
    parser.add_argument("--online", action="store_true",
                        help="also fetch the entry from the transparency log")
    parser.add_argument("--record", help="path of the publication record")
    args = parser.parse_args()

    record_path = Path(args.record) if args.record else (BASE / RECORD_REL)
    key_path = BASE / PUBLIC_KEY_REL
    status, findings = check_offline(record_path, key_path)
    print("ANCHOR_PUBLICATION_RECORD=" + status)
    for finding in findings:
        print("  " + finding)

    if args.online:
        import anchor_publication
        record = json.loads(record_path.read_text(encoding="utf-8"))
        result = anchor_publication.verify(None, record_path,
                                           str((record.get("transparency_log") or {})
                                               .get("base_url")
                                               or anchor_publication.DEFAULT_LOG_BASE))
        print("ANCHOR_PUBLICATION_REMOTE=" + result["status"])
        for key, value in sorted(result["checks"].items()):
            print("  CHECK %-34s %s" % (key, "YES" if value is True else
                                        ("NO" if value is False else value)))
        for finding in result["findings"]:
            print("  FINDING=" + finding)
        if result["status"] != "MATCH":
            status = "MISMATCH" if result["status"] == "MISMATCH" else "INDETERMINATE"

    print("ANCHOR_PUBLICATION=%s" % status)
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 3, "BLOCKED": 3}[status]


if __name__ == "__main__":
    raise SystemExit(main())
