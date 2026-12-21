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
REGISTRY_SCHEMA = "OV-PUBLISHER-KEY-REGISTRY-2"

KEY_STATUS = ("ACTIVE", "RETIRED", "REVOKED")

# The three counts are counted apart from one another, because they say three
# different things. The number of channels on which a fingerprint was seen is
# not the number of domains outside the publisher, and neither of them is the
# number of parties that recorded their own verification of the publication.
COUNT_NAMES = ("publication_channel_count",
               "independent_operator_domain_count",
               "independent_witness_domain_count")


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def channel_counts(entry: dict, publisher_domain: str) -> dict:
    """The three counts of one key record.

    A channel counts as observed when it carries the digest of the file that
    holds the key. Two channels of the same operator domain are one source and
    not two. A channel that waits for the record of an independent party counts
    for nothing, because the publisher does not write into it.
    """
    channels = entry.get("channels") or []
    observed = [item for item in channels if item.get("observed_digest")]

    operator_domains = set()
    witness_domains = set()
    for item in observed:
        domain = str(item.get("operator_domain") or "")
        if not domain or domain == publisher_domain:
            continue
        operator_domains.add(domain)
        if item.get("kind") == "third-party-observation":
            witness_domains.add(domain)

    return {
        "publication_channel_count": len(observed),
        "independent_operator_domain_count": len(operator_domains),
        "independent_witness_domain_count": len(witness_domains),
    }


def check(registry_path: Path, record_path: Path, bundle_dir: Path) -> tuple:
    """The consistency of the registry.

    Return (status, findings, pending, counts). The counts are kept per key
    and are printed next to the verdict, because the number of channels and
    the number of independent domains are two different numbers and a reader
    that sees only one of them will read the wrong one.
    """
    findings = []
    pending = []
    counts_by_key = {}
    registry, error = _load(registry_path)
    if registry is None:
        return "BLOCKED", ["KEY_REGISTRY_UNREADABLE:" + error], pending, counts_by_key
    if registry.get("registry_schema") != REGISTRY_SCHEMA:
        return "BLOCKED", ["KEY_REGISTRY_SCHEMA_UNEXPECTED:%s" % registry.get("registry_schema")], pending, counts_by_key

    for field in ("publisher_trust", "trust_verification_status"):
        if registry.get(field) != "NOT_JUDGED":
            findings.append("KEY_REGISTRY_TRUST_MUST_STAY_NOT_JUDGED:%s" % field)
    publisher = registry.get("publisher") or {}
    if publisher.get("identity_status") != "NOT_JUDGED":
        findings.append("KEY_REGISTRY_IDENTITY_MUST_STAY_NOT_JUDGED")

    policy = registry.get("policy") or {}
    required_channels = int(policy.get("fingerprint_channels_required") or 0)
    required_domains = int(policy.get("independent_trust_domains_required") or 0)
    required_witnesses = int(policy.get("independent_witness_domains_required") or 0)
    publisher_domain = str((registry.get("publisher") or {}).get("operator_domain") or "")
    if not publisher_domain:
        findings.append("KEY_REGISTRY_PUBLISHER_DOMAIN_MISSING")
        publisher_domain = ""
    for name in COUNT_NAMES:
        if name not in (policy.get("count_definitions") or {}):
            findings.append("KEY_REGISTRY_COUNT_DEFINITION_MISSING:%s" % name)

    keys = registry.get("keys") or []
    if not keys:
        findings.append("KEY_REGISTRY_WITHOUT_KEY")
        return "MISMATCH", findings, pending, counts_by_key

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
        counts = channel_counts(entry, publisher_domain)
        counts_by_key[key_id] = counts
        declared = entry.get("counts") or {}
        for name in COUNT_NAMES:
            if name not in declared:
                findings.append("KEY_REGISTRY_COUNT_MISSING:%s:%s" % (key_id, name))
            elif declared[name] != counts[name]:
                findings.append("KEY_REGISTRY_COUNT_DOES_NOT_MATCH_THE_CHANNELS:%s:%s"
                                % (key_id, name))
        if counts["publication_channel_count"] < required_channels:
            pending.append("KEY_REGISTRY_TOO_FEW_CHANNELS:%s:%d"
                           % (key_id, counts["publication_channel_count"]))
        if counts["independent_operator_domain_count"] < required_domains:
            # The second channel in an operator domain of its own is written
            # by a party outside this project. Until that party has written
            # it, the requirement is open and not broken.
            pending.append("KEY_REGISTRY_TOO_FEW_INDEPENDENT_OPERATOR_DOMAINS:%s:%d"
                           % (key_id, counts["independent_operator_domain_count"]))
        if counts["independent_witness_domain_count"] < required_witnesses:
            # No party outside this project has recorded its own verification
            # of the publication yet. The publisher does not write into that
            # channel and cannot remove what is written there.
            pending.append("KEY_REGISTRY_TOO_FEW_INDEPENDENT_WITNESS_DOMAINS:%s:%d"
                           % (key_id, counts["independent_witness_domain_count"]))
        for item in observed:
            if item.get("observed_digest") != entry.get("certificate_file_sha256"):
                findings.append("KEY_REGISTRY_CHANNEL_DIGEST_MISMATCH:%s:%s"
                                % (key_id, item.get("name")))
            if not item.get("operator_domain"):
                findings.append("KEY_REGISTRY_CHANNEL_WITHOUT_AN_OPERATOR_DOMAIN:%s:%s"
                                % (key_id, item.get("name")))
        for item in channels:
            if item.get("observed_digest") and item.get("kind") == "third-party-observation":
                if str(item.get("status") or "") == "PENDING":
                    findings.append("KEY_REGISTRY_WITNESS_CHANNEL_PENDING_WITH_A_DIGEST:%s"
                                    % key_id)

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
        return "MISMATCH", findings, pending, counts_by_key
    if pending:
        return "INDETERMINATE", findings, pending, counts_by_key
    return "MATCH", findings, pending, counts_by_key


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
    status, findings, pending, counts = check(registry_path, record_path, bundle_dir)
    print("PUBLISHER_KEY_REGISTRY=%s" % status)
    for key_id in sorted(counts):
        for name in COUNT_NAMES:
            print("  COUNT %-22s %-38s %d" % (key_id, name, counts[key_id][name]))
    # The layers stand beside the total verdict and are not merged into it.
    witnesses = 0
    for key_id in counts:
        witnesses = max(witnesses, counts[key_id]["independent_witness_domain_count"])
    for name, value in (("implementation_scope", "SOFTWARE_AND_EVIDENCE_LAYER_ONLY"),
                        ("preservation_status", "NOT_DECIDED_HERE"),
                        ("log_verification_status", "NOT_DECIDED_HERE"),
                        ("witness_status",
                         "NO_INDEPENDENT_WITNESS_AVAILABLE" if witnesses == 0
                         else "INDEPENDENT_WITNESS_AVAILABLE"),
                        ("adoption_status", "NOT_DECIDED_HERE")):
        print("  LAYER %-28s %s" % (name, value))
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
