# -*- coding: utf-8 -*-
"""OVC-11 round 25: check the fixed trust roots without using the network.

A digest that this project writes is not, on its own, a trust root. This tool
checks that the digests named in the bootstrap record agree with the digests in
the record of trust roots, that every root names the address and the operator
from which a reader can obtain it outside the publisher, and that the publisher
has not written a reader's observation on the reader's behalf.

The four questions stay apart. The availability of a source is decided by a
different tool that uses the network; this offline tool leaves that dimension
undecided instead of borrowing an answer from somewhere else.

  python tools/verify_trust_root_bootstrap.py

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
BOOTSTRAP_REL = "reports/release/trust-root-bootstrap.json"
TRUST_ROOTS_REL = "reports/release/trust-roots.json"
SCHEMA = "OV-TRUST-ROOT-BOOTSTRAP-1"
VERDICTS = ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")
FIELDS = ("TRUST_ROOT_DIGEST_STATUS", "TRUST_ROOT_SOURCE_AVAILABILITY",
          "TRUST_ROOT_OPERATOR_DOMAIN", "TRUST_ROOT_INDEPENDENCE_STATUS",
          "TRUST_ROOT_AUTHENTICITY")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def _published_digests(roots: dict) -> dict:
    """The digests that the trust root record publishes, by root name."""
    result = {}
    log_key = roots.get("log_public_key") or {}
    if log_key.get("name"):
        result[str(log_key["name"])] = {
            "sha256": log_key.get("sha256"),
            "extra": {},
        }
    for item in roots.get("timestamp_roots") or []:
        if item.get("name"):
            result[str(item["name"])] = {
                "sha256": item.get("sha256"),
                "extra": {"leaf_certificate_sha256": item.get("leaf_certificate_sha256")},
            }
    return result


def check(bootstrap_path: Path, roots_path: Path) -> tuple:
    """Return (status, findings, fields_by_root)."""
    findings = []
    bootstrap, error = _load(bootstrap_path)
    if bootstrap is None:
        return "BLOCKED", ["TRUST_ROOT_BOOTSTRAP_UNREADABLE:" + error], {}
    if bootstrap.get("trust_root_bootstrap_schema") != SCHEMA:
        return "BLOCKED", ["TRUST_ROOT_BOOTSTRAP_SCHEMA_UNEXPECTED:%s"
                           % bootstrap.get("trust_root_bootstrap_schema")], {}
    roots, error = _load(roots_path)
    if roots is None:
        return "BLOCKED", ["TRUST_ROOT_RECORD_UNREADABLE:" + error], {}
    if roots.get("trust_roots_schema") != "OV-TRUST-ROOTS-1":
        return "BLOCKED", ["TRUST_ROOT_RECORD_SCHEMA_UNEXPECTED"], {}

    published = _published_digests(roots)
    observations = bootstrap.get("third_party_observations")
    if not isinstance(observations, list):
        findings.append("TRUST_ROOT_OBSERVATIONS_NOT_A_LIST")
        observations = []

    publisher_domain = "sinoshop-open"
    fields_by_root = {}
    for item in bootstrap.get("roots") or []:
        name = str(item.get("name") or "")
        domain = str(item.get("operator_domain") or "")
        fixed = str(item.get("fixed_digest_sha256") or "")
        fields = {
            "TRUST_ROOT_DIGEST_STATUS": "INDETERMINATE",
            "TRUST_ROOT_SOURCE_AVAILABILITY": "INDETERMINATE",
            "TRUST_ROOT_OPERATOR_DOMAIN": domain or "UNNAMED",
            "TRUST_ROOT_INDEPENDENCE_STATUS": "INDETERMINATE",
            "TRUST_ROOT_AUTHENTICITY": "NOT_JUDGED",
        }
        fields_by_root[name] = fields

        if not name or fixed in ("", "None"):
            findings.append("TRUST_ROOT_BOOTSTRAP_ROOT_UNNAMED_OR_UNDIGESTED")
            continue
        if not HEX64.match(fixed):
            findings.append("TRUST_ROOT_FIXED_DIGEST_NOT_SHA256:%s" % name)
            fields["TRUST_ROOT_DIGEST_STATUS"] = "BLOCKED"
            continue

        other = published.get(name)
        if other is None:
            findings.append("TRUST_ROOT_BOOTSTRAP_ROOT_NOT_IN_THE_TRUST_ROOT_RECORD:%s" % name)
            continue
        if other.get("sha256") == fixed:
            fields["TRUST_ROOT_DIGEST_STATUS"] = "MATCH"
        else:
            fields["TRUST_ROOT_DIGEST_STATUS"] = "MISMATCH"
            findings.append("TRUST_ROOT_FIXED_DIGEST_DOES_NOT_MATCH_THE_RECORD:%s" % name)

        for field, value in (other.get("extra") or {}).items():
            if value is not None and item.get(field) != value:
                findings.append("TRUST_ROOT_EXTRA_DIGEST_DOES_NOT_MATCH:%s:%s" % (name, field))
                fields["TRUST_ROOT_DIGEST_STATUS"] = "MISMATCH"

        if not domain:
            findings.append("TRUST_ROOT_OPERATOR_DOMAIN_MISSING:%s" % name)
        if item.get("operator_independent_of_publisher") is not True:
            findings.append("TRUST_ROOT_OPERATOR_NOT_DECLARED_INDEPENDENT:%s" % name)
        sources = item.get("out_of_band_acquisition") or []
        if not isinstance(sources, list) or not sources:
            findings.append("TRUST_ROOT_HAS_NO_OUT_OF_BAND_SOURCE:%s" % name)
        for source in sources if isinstance(sources, list) else []:
            for field in ("kind", "method", "operator", "url"):
                if not source.get(field):
                    findings.append("TRUST_ROOT_SOURCE_FIELD_MISSING:%s:%s" % (name, field))
            if source.get("operator") == publisher_domain:
                findings.append("TRUST_ROOT_SOURCE_OPERATED_BY_THE_PUBLISHER:%s" % name)

        for observation in observations:
            if str(observation.get("root_name") or "") != name:
                continue
            observer = str(observation.get("observer") or "")
            if observer == publisher_domain or not observer:
                findings.append("TRUST_ROOT_OBSERVATION_WRITTEN_BY_THE_PUBLISHER:%s" % name)
                continue
            for field in ("acquired_at", "source_url", "observed_sha256"):
                if not observation.get(field):
                    findings.append("TRUST_ROOT_OBSERVATION_FIELD_MISSING:%s:%s" % (name, field))
            if observation.get("observed_sha256") != fixed:
                findings.append("TRUST_ROOT_OBSERVATION_CONTRADICTS_THE_FIXED_DIGEST:%s" % name)
                fields["TRUST_ROOT_INDEPENDENCE_STATUS"] = "MISMATCH"
            elif all(observation.get(field) for field in
                     ("acquired_at", "source_url", "observed_sha256")):
                fields["TRUST_ROOT_INDEPENDENCE_STATUS"] = "MATCH"

    for name in published:
        if name not in fields_by_root:
            findings.append("TRUST_ROOT_IN_THE_RECORD_BUT_NOT_IN_THE_BOOTSTRAP:%s" % name)

    if any("MISMATCH" in item.values() for item in fields_by_root.values()):
        status = "MISMATCH"
    elif findings:
        status = "MISMATCH"
    elif fields_by_root and all(
            item[field] == "MATCH"
            for item in fields_by_root.values()
            for field in ("TRUST_ROOT_DIGEST_STATUS",
                          "TRUST_ROOT_SOURCE_AVAILABILITY",
                          "TRUST_ROOT_INDEPENDENCE_STATUS")):
        status = "MATCH"
    else:
        status = "INDETERMINATE"
    return status, findings, fields_by_root


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check the bootstrap of the fixed trust roots, offline.")
    parser.add_argument("--bootstrap", help="path of the bootstrap record")
    parser.add_argument("--trust-roots", help="path of the record of trust roots")
    args = parser.parse_args()

    bootstrap_path = Path(args.bootstrap).resolve() if args.bootstrap else (BASE / BOOTSTRAP_REL)
    roots_path = Path(args.trust_roots).resolve() if args.trust_roots else (BASE / TRUST_ROOTS_REL)
    status, findings, fields = check(bootstrap_path, roots_path)

    print("TRUST_ROOT_BOOTSTRAP=%s" % status)
    for name, values in fields.items():
        print("TRUST_ROOT %s" % name)
        for field in FIELDS:
            print("  %-34s %s" % (field, values.get(field)))
    for finding in findings:
        print("  FINDING=%s" % finding)
    print("VERIFICATION_STATUS=%s" % status)
    code = {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 0, "BLOCKED": 3}[status]
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
