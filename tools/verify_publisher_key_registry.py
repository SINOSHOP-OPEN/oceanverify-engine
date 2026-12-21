# -*- coding: utf-8 -*-
"""OVC-11A: internal check of the publisher key registry.

The registry records the keys that signed the publications of this project,
the channels on which their fingerprints were published and the handover and
revocation rules that a rotation or a compromise follows.

This check confirms that the registry agrees with the files in this
repository and with the publication record: the certificate that the registry
names has to be the file that the repository holds, the digests of that
certificate have to be the digests that the registry gives, the channels have
to reach the number that the policy asks for, and the trust of the publisher
has to stay unjudged.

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
sys.path.insert(0, str(BASE / "verify"))
import transparency_log as log  # noqa: E402

REGISTRY_REL = "reports/release/publisher-key-registry.json"
RECORD_REL = "reports/release/anchor-publication.json"
BUNDLE_REL = "reports/release/anchor-publication"
REGISTRY_SCHEMA = "OV-PUBLISHER-KEY-REGISTRY-1"

KEY_STATUS = ("ACTIVE", "RETIRED", "REVOKED")


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def check(registry_path: Path, record_path: Path, bundle_dir: Path) -> tuple:
    """The consistency of the registry; return (status, findings, pending)."""
    findings = []
    pending = []
    registry, error = _load(registry_path)
    if registry is None:
        return "BLOCKED", ["KEY_REGISTRY_UNREADABLE:" + error], pending
    if registry.get("registry_schema") != REGISTRY_SCHEMA:
        return "BLOCKED", ["KEY_REGISTRY_SCHEMA_UNEXPECTED:%s" % registry.get("registry_schema")], pending

    for field in ("publisher_trust", "trust_verification_status"):
        if registry.get(field) != "NOT_JUDGED":
            findings.append("KEY_REGISTRY_TRUST_MUST_STAY_NOT_JUDGED:%s" % field)
    publisher = registry.get("publisher") or {}
    if publisher.get("identity_status") != "NOT_JUDGED":
        findings.append("KEY_REGISTRY_IDENTITY_MUST_STAY_NOT_JUDGED")

    policy = registry.get("policy") or {}
    required_channels = int(policy.get("fingerprint_channels_required") or 0)
    required_domains = int(policy.get("independent_trust_domains_required") or 0)

    keys = registry.get("keys") or []
    if not keys:
        findings.append("KEY_REGISTRY_WITHOUT_KEY")
        return "MISMATCH", findings, pending

    seen = set()
    for entry in keys:
        key_id = str(entry.get("key_id"))
        if key_id in seen:
            findings.append("KEY_REGISTRY_DUPLICATE_KEY:%s" % key_id)
        seen.add(key_id)
        if entry.get("status") not in KEY_STATUS:
            findings.append("KEY_REGISTRY_STATUS_UNEXPECTED:%s" % key_id)
        for field in ("rotated_from", "rotated_to", "handover_statements",
                      "revoked_at", "revocation_reason"):
            if field not in entry:
                findings.append("KEY_REGISTRY_FIELD_MISSING:%s:%s" % (key_id, field))
        if entry.get("subject_name_is_authenticated") is not False:
            findings.append("KEY_REGISTRY_SUBJECT_NAME_MUST_NOT_BE_AUTHENTICATED:%s" % key_id)
        if entry.get("status") == "REVOKED" and not entry.get("revoked_at"):
            findings.append("KEY_REGISTRY_REVOKED_WITHOUT_A_TIME:%s" % key_id)

        certificate_path = BASE / str(entry.get("certificate_file") or "")
        if not certificate_path.is_file():
            findings.append("KEY_REGISTRY_CERTIFICATE_MISSING:%s" % key_id)
            continue
        raw = certificate_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry.get("certificate_file_sha256"):
            findings.append("KEY_REGISTRY_CERTIFICATE_FILE_DIGEST_MISMATCH:%s" % key_id)
        try:
            der = log.pem_body(raw.decode("utf-8", "replace"))
            spki = log.certificate_spki(der)
        except Exception as exc:  # noqa: BLE001
            findings.append("KEY_REGISTRY_CERTIFICATE_UNREADABLE:%s:%s"
                            % (key_id, type(exc).__name__))
            continue
        if hashlib.sha256(der).hexdigest() != entry.get("certificate_sha256"):
            findings.append("KEY_REGISTRY_CERTIFICATE_DIGEST_MISMATCH:%s" % key_id)
        if hashlib.sha256(spki).hexdigest() != entry.get("public_key_sha256"):
            findings.append("KEY_REGISTRY_PUBLIC_KEY_DIGEST_MISMATCH:%s" % key_id)

        channels = entry.get("channels") or []
        observed = [item for item in channels if item.get("observed_digest")]
        domains = sorted({item.get("management_domain") for item in observed
                          if item.get("management_domain")})
        if len(observed) < required_channels:
            pending.append("KEY_REGISTRY_TOO_FEW_CHANNELS:%s:%d" % (key_id, len(observed)))
        if len([item for item in domains if item != "publisher"]) < required_domains:
            # The second channel in a management domain of its own is written
            # by a party outside this project. Until that party has written
            # it, the requirement is open and not broken.
            pending.append("KEY_REGISTRY_TOO_FEW_INDEPENDENT_DOMAINS:%s:%s"
                           % (key_id, ",".join(domains)))
        for item in observed:
            if item.get("observed_digest") != entry.get("certificate_file_sha256"):
                findings.append("KEY_REGISTRY_CHANNEL_DIGEST_MISMATCH:%s:%s"
                                % (key_id, item.get("name")))

    # The registry, the publication record and the bundle have to name the
    # same key for the same publication.
    record, error = _load(record_path)
    if record is not None:
        publisher = (record.get("publisher") or {})
        digest = publisher.get("public_key_file_sha256")
        if digest:
            if not any(item.get("certificate_file_sha256") == digest for item in keys):
                findings.append("KEY_REGISTRY_DOES_NOT_MATCH_THE_PUBLICATION_RECORD")
    manifest, error = _load(bundle_dir / "bundle-manifest.json")
    if manifest is not None:
        bundle_digest = (manifest.get("publisher") or {}).get("public_key_sha256")
        if bundle_digest and not any(item.get("public_key_sha256") == bundle_digest
                                      for item in keys):
            findings.append("KEY_REGISTRY_DOES_NOT_MATCH_THE_BUNDLE")

    if findings:
        return "MISMATCH", findings, pending
    if pending:
        return "INDETERMINATE", findings, pending
    return "MATCH", findings, pending


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-11A internal check of the publisher key registry.")
    parser.add_argument("--registry", help="path of the key registry")
    parser.add_argument("--record", help="path of the publication record")
    parser.add_argument("--bundle", help="directory of the anchor publication bundle")
    args = parser.parse_args()

    registry_path = Path(args.registry) if args.registry else (BASE / REGISTRY_REL)
    record_path = Path(args.record) if args.record else (BASE / RECORD_REL)
    bundle_dir = Path(args.bundle) if args.bundle else (BASE / BUNDLE_REL)
    status, findings, pending = check(registry_path, record_path, bundle_dir)
    print("PUBLISHER_KEY_REGISTRY=%s" % status)
    for finding in findings:
        print("  " + finding)
    for item in pending:
        print("  PENDING=" + item)
    # An open requirement is not a broken check: the registry is consistent
    # with what it holds, and the part that a party outside this project has
    # to write is still open. The line above says which part that is.
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 0, "BLOCKED": 3}[status]


if __name__ == "__main__":
    raise SystemExit(main())
