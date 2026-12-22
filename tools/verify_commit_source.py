# -*- coding: utf-8 -*-
"""OVC-11 round 28 (R28-01): separate the two commit ROLES, not their hashes.

A contract source commit is the commit whose tree holds the canonical rule
contract. A release source commit is the complete source-tree commit the
published package and the remote replay were built from. They are two roles.
The roles are distinct by definition, but the two roles MAY be carried by one
and the same commit: a single later release can contain the contract, the full
source tree and the publication manifest together. Round 27 wrongly required
the two hashes to differ, which would reject a legitimate one-commit release.

This check reads the commit fields from the records that declare them and
confirms that the commit-source map restates them exactly. It applies the
four-state verdict to the role separation:

  * two different commits, each source correctly attributed   -> MATCH
  * one commit carrying both roles, explicitly declared and
    confirmed by the lock and by all three release records     -> MATCH
  * the two fields swapped, or evidence attributed across them -> MISMATCH
  * a declaring record cannot be obtained or verified          -> INDETERMINATE
  * a commit value is not a supported 40-hex object name       -> BLOCKED

It adds no algorithm and creates no digest cycle: the map is an appended
record, not an input to the digests it names. This tool is offline: it reads
commit fields from records and never fetches git objects. Round 29 (R29-01)
therefore reports three explicit layers so a record MATCH is never restated as
an object-content verification:

  * commit_source_record_status    - the declaring records agree (MATCH here)
  * commit_object_retrieval_status - git objects obtained (INDETERMINATE here)
  * commit_role_content_status     - tree contents checked (INDETERMINATE here)

Object retrieval and role content stay INDETERMINATE. Only a verifier that
actually fetches the object and inspects its tree may raise them, and a real
content contradiction would be MISMATCH. No such verifier exists here.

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

SCHEMA = "OV-COMMIT-SOURCE-2"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
STATUS_ALLOWED = {"MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED"}

# Findings that mean the declaring evidence cannot be obtained or verified.
UNVERIFIABLE_PREFIXES = (
    "CONTRACT_LOCK_UNREADABLE",
    "RELEASE_RECORD_UNREADABLE",
)


def _load(base: Path, rel: str):
    try:
        return json.loads((base / rel).read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001
        return None, type(exc).__name__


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
            # A value that is not a 40-hex object name is an unsupported
            # commit format, not a disagreement between two valid records.
            findings.append("COMMIT_FORMAT_UNSUPPORTED:" + name)

    # R28-01: the two ROLES are distinct by definition; the two HASHES may be
    # equal. What must be declared is the role separation, and when the hashes
    # are equal the record must state that the one commit carries both roles.
    role = source.get("role_separation") or {}
    if role.get("the_two_fields_have_distinct_roles") is not True:
        findings.append("ROLE_SEPARATION_NOT_DECLARED")
    equal_commits = bool(HEX40.match(declared_contract)
                         and HEX40.match(declared_release)
                         and declared_contract == declared_release)
    if equal_commits:
        if role.get("same_commit_carries_both_roles") is not True:
            findings.append("EQUAL_COMMITS_WITHOUT_DUAL_ROLE_DECLARATION")
    elif HEX40.match(declared_contract) and HEX40.match(declared_release):
        if role.get("same_commit_carries_both_roles") is True:
            findings.append("DIFFERENT_COMMITS_WITH_DUAL_ROLE_DECLARATION")

    # Contract source: the lock file must agree with the map. When the two
    # commits are equal this is what confirms that the same object is the
    # contract source as well as the release source.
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

    # Evidence must never be attributed across the two roles.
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

    # The role separation verdict is reported next to the overall status. It
    # uses the same four states and never becomes a new total status.
    if any(item.startswith("COMMIT_FORMAT_UNSUPPORTED") for item in findings):
        role_status = "BLOCKED"
    elif any(item.startswith(UNVERIFIABLE_PREFIXES) for item in findings):
        role_status = "INDETERMINATE"
    elif findings:
        role_status = "MISMATCH"
    else:
        role_status = "MATCH"

    # R29-01: three explicit layers. A record-level MATCH proves only that the
    # declaring records agree. It does NOT prove the git objects were obtained
    # or that their tree contents match the roles claimed. Those two layers
    # stay INDETERMINATE because this offline tool never fetches an object or
    # inspects a tree. Keeping them as separate named fields prevents a record
    # MATCH from being restated as an object-content verification.
    fields = {
        "contract_source_commit": declared_contract,
        "release_source_commit": declared_release,
        "commits_are_equal": "true" if equal_commits else "false",
        "commit_source_record_status": role_status,
        "commit_object_retrieval_status": "INDETERMINATE",
        "commit_role_content_status": "INDETERMINATE",
        "commit_source_role_separation_status": role_status,
        "commit_source_mapping_status": declared_status or "INDETERMINATE",
    }

    status = "MATCH"
    if findings:
        status = "MISMATCH"
    if any(item.startswith("COMMIT_FORMAT_UNSUPPORTED")
           or item.startswith("COMMIT_SOURCE_UNREADABLE")
           or item.startswith("COMMIT_SOURCE_SCHEMA")
           or item == "COMMIT_SOURCE_STATUS_UNKNOWN"
           for item in findings):
        status = "BLOCKED"
    if status == "MISMATCH" and any(
            item.startswith(UNVERIFIABLE_PREFIXES) for item in findings) \
            and not any(not item.startswith(UNVERIFIABLE_PREFIXES)
                        for item in findings):
        # Only the declaring records could not be obtained; there is no
        # contradiction between records, so the honest state is undecided.
        status = "INDETERMINATE"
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
        "object_scope_note": (
            "This offline verifier reads commit fields from records and never "
            "fetches git objects. commit_source_record_status may be MATCH "
            "because the declaring records agree, but "
            "commit_object_retrieval_status and commit_role_content_status "
            "stay INDETERMINATE. A record MATCH is not a statement that an "
            "object was obtained or that its tree contents were checked, and "
            "is never promoted to one."),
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
        print("  %-40s %s" % (name, fields[name]))
    for finding in findings:
        print("  FINDING=%s" % finding)
    print("VERIFICATION_STATUS=%s" % status)
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
