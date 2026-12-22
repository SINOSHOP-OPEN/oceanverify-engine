# -*- coding: utf-8 -*-
"""OVC-11 round 27 (R27-02): keep the two commit sources distinct.

A contract source commit is the commit whose tree holds the canonical rule
contract. A release source commit is the complete source-tree commit the
published package and the remote replay were built from. They are different
objects. Evidence of one must not be attributed to the other.

This check reads the commit fields from the records that declare them, and
confirms that the commit-source map restates them exactly. It refuses a map
that merges the two sources, drops one, or claims the release source evidence
belongs to the contract source. It adds no algorithm and creates no digest
cycle: the map is an appended record, not an input to the digests it names.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only. No network, no credentials, standard library.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
SOURCE_REL = "reports/release/commit-source.json"
CONTRACT_LOCK_REL = "standards/public-risk-rule-contract.lock.json"
RELEASE_MANIFEST_REL = "reports/release/release-manifest.json"
SOURCE_TREE_REL = "reports/release/source-tree-manifest.json"
REPLAY_REL = "reports/release/replay-result.json"

SCHEMA = "OV-COMMIT-SOURCE-1"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
STATUS_ALLOWED = {"MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED"}


def _load(base: Path, rel: str):
    try:
        return json.loads((base / rel).read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001
        return None, type(exc).__name__


def _field(obj: dict, dotted: str):
    cur = obj
    for part in dotted.split(":"):
        cur = cur.get(part) if isinstance(cur, dict) else None
        if cur is None:
            return None
    return cur


def check(base: Path) -> tuple:
    """Return (status, findings, fields)."""
    findings = []
    source, err = _load(base, SOURCE_REL)
    if source is None:
        return "BLOCKED", ["COMMIT_SOURCE_UNREADABLE:" + err], {}
    if source.get("commit_source_schema") != SCHEMA:
        return "BLOCKED", ["COMMIT_SOURCE_SCHEMA_UNEXPECTED"], {}

    declared_contract = str((source.get("contract_source_commit") or {}).get("commit") or "")
    declared_release = str((source.get("release_source_commit") or {}).get("commit") or "")
    for name, value in (("contract_source_commit", declared_contract),
                        ("release_source_commit", declared_release)):
        if not HEX40.match(value):
            findings.append("COMMIT_NOT_A_FULL_SHA256:" + name)

    # Contract source: the lock file must agree with the map.
    lock, err = _load(base, CONTRACT_LOCK_REL)
    if lock is None:
        findings.append("CONTRACT_LOCK_UNREADABLE:" + err)
    else:
        actual_contract = str(lock.get("canonical_commit") or "")
        if actual_contract != declared_contract:
            findings.append("CONTRACT_SOURCE_DOES_NOT_MATCH_LOCK")

    # Release source: three records must restate one and the same commit, and
    # the map must agree with all of them.
    release_fields = {
        "release-manifest": (RELEASE_MANIFEST_REL, "release_commit"),
        "source-tree-manifest": (SOURCE_TREE_REL, "source_commit"),
        "replay-result": (REPLAY_REL, "release_commit"),
    }
    observed_release = []
    for name, (rel, field) in release_fields.items():
        obj, err = _load(base, rel)
        if obj is None:
            findings.append("RELEASE_RECORD_UNREADABLE:" + name)
            continue
        value = str(obj.get(field) or "")
        observed_release.append((name, value))
        if value != declared_release:
            findings.append("RELEASE_SOURCE_DOES_NOT_MATCH_RECORD:" + name)
    if observed_release and len({v for _, v in observed_release}) > 1:
        findings.append("RELEASE_SOURCE_RECORDS_DISAGREE")

    # The two sources must be recorded as distinct, and the release evidence
    # must not be attributed to the contract source.
    distinct = source.get("distinctness") or {}
    if distinct.get("the_two_fields_are_different") is not True:
        findings.append("DISTINCTNESS_NOT_DECLARED")
    if HEX40.match(declared_contract) and HEX40.match(declared_release) \
            and declared_contract == declared_release:
        if distinct.get("the_two_fields_are_different") is True:
            findings.append("DISTINCTNESS_CLAIM_CONTRADICTED_BY_EQUAL_COMMITS")

    contract_src = source.get("contract_source_commit") or {}
    release_src = source.get("release_source_commit") or {}
    if "release package" in str(contract_src.get("proves") or ""):
        findings.append("RELEASE_EVIDENCE_ATTRIBUTED_TO_CONTRACT_SOURCE")
    if "rule contract content" in str(release_src.get("proves") or ""):
        findings.append("CONTRACT_EVIDENCE_ATTRIBUTED_TO_RELEASE_SOURCE")

    status_field = source.get("status") or {}
    declared_status = str(status_field.get("commit_source_mapping_status") or "")
    if declared_status not in STATUS_ALLOWED:
        findings.append("COMMIT_SOURCE_STATUS_UNKNOWN")

    fields = {
        "contract_source_commit": declared_contract,
        "release_source_commit": declared_release,
        "commit_source_mapping_status": declared_status or "INDETERMINATE",
    }

    status = "MATCH"
    if findings:
        status = "MISMATCH"
    if any(item.startswith("COMMIT_SOURCE_UNREADABLE")
           or item.startswith("COMMIT_SOURCE_SCHEMA")
           or item == "COMMIT_SOURCE_STATUS_UNKNOWN"
           for item in findings):
        status = "BLOCKED"
    if status == "MATCH" and declared_status != "MATCH":
        status = "INDETERMINATE"
    fields["commit_source_mapping_status"] = status
    return status, findings, fields


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="repository base directory")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args()

    base = Path(args.base).resolve() if args.base else BASE
    status, findings, fields = check(base)
    report = {
        "report_type": "COMMIT_SOURCE_VERIFICATION",
        "status": status,
        "fields": fields,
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
    print("COMMIT_SOURCE=%s" % status)
    for name in sorted(fields):
        print("  %-32s %s" % (name, fields[name]))
    for finding in findings:
        print("  FINDING=%s" % finding)
    print("VERIFICATION_STATUS=%s" % status)
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
