# -*- coding: utf-8 -*-
"""OVC-11B: internal check of the preservation mirrors of the anchor bytes.

The bytes of the anchor live outside the archive that the anchor describes. A
mirror is a second place where the same bytes can be fetched. This check reads
the record of the mirrors and confirms that it agrees with the publication
record of the anchor, that the acceptance states that the record declares are
the ones that its own mirrors imply, and, when the network is asked for, that
the mirrors still hold the bytes that the record says they hold.

A mirror is read as bytes. The body is never decoded as text and never
written back, because a text decoding of a body changes the bytes that are
compared: a body whose line endings are carriage return and line feed comes
back seventeen bytes shorter when it is read as text on a platform that
normalises the line endings of a text file. That mistake has been made once
in this project and is recorded in the file of the mirrors.

  python tools/verify_preservation_mirrors.py
  python tools/verify_preservation_mirrors.py --check-mirrors

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
RECORD_REL = "reports/release/preservation-mirrors.json"
PUBLICATION_REL = "reports/release/anchor-publication.json"
RECORD_SCHEMA = "OV-PRESERVATION-MIRRORS-1"

# The states that the acceptance of the preservation is made of. They are
# judged one by one: one mirror that holds the bytes does not make the two
# mirrors hold the same bytes.
ACCEPTANCE_STATES = ("MIRROR_A_RETRIEVAL", "MIRROR_B_RETRIEVAL",
                      "MIRROR_A_DIGEST", "MIRROR_B_DIGEST",
                      "CROSS_MIRROR_CONTENT_MATCH", "RETENTION_POLICY_AVAILABLE")

VERDICTS = ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")

USER_AGENT = "oceanverify-preservation-mirrors"


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def fetch_bytes(url: str, timeout: int = 90):
    """Fetch a URL and return (status, content type, bytes).

    The body is read as bytes and never as text. A server may send the body
    compressed even when nobody asked for it, and the compressed bytes are
    not the bytes that the server holds.
    """
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Encoding": "identity",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            content_type = str(response.headers.get("Content-Type") or "")
            encoding = str(response.headers.get("Content-Encoding") or "").lower()
            status = response.status
    except Exception as exc:  # noqa: BLE001 - the caller reports the type
        return -1, "", ("%s: %s" % (type(exc).__name__, exc)).encode("utf-8", "replace")

    if raw[:2] == b"\x1f\x8b" or "gzip" in encoding:
        try:
            raw = gzip.decompress(raw)
        except Exception:  # noqa: BLE001 - the caller reports the failure
            return status, content_type, raw
    return status, content_type, raw


def implied_states(mirrors: list) -> dict:
    """The acceptance states that the mirror records imply.

    The states are derived from the mirrors and not read from the record, so
    that a record that declares a state its own mirrors do not support is
    caught.
    """
    first = mirrors[0] if len(mirrors) > 0 else {}
    second = mirrors[1] if len(mirrors) > 1 else {}

    domains = {item.get("operator_domain") for item in mirrors
               if item.get("operator_domain") and item.get("observed_sha256")}

    states = {
        "MIRROR_A_RETRIEVAL": first.get("retrieval_status", "INDETERMINATE"),
        "MIRROR_B_RETRIEVAL": second.get("retrieval_status", "INDETERMINATE"),
        "MIRROR_A_DIGEST": first.get("digest_status", "INDETERMINATE"),
        "MIRROR_B_DIGEST": second.get("digest_status", "INDETERMINATE"),
        "RETENTION_POLICY_AVAILABLE": first.get("retention_policy_status", "INDETERMINATE"),
    }
    if len(domains) >= 2 and second.get("digest_status") == "MATCH" \
            and second.get("observed_sha256") == first.get("observed_sha256"):
        states["CROSS_MIRROR_CONTENT_MATCH"] = "MATCH"
    else:
        states["CROSS_MIRROR_CONTENT_MATCH"] = "INDETERMINATE"
    return states


def check(record_path: Path, publication_path: Path) -> tuple:
    """The consistency of the record; return (status, findings, states)."""
    findings = []
    record, error = _load(record_path)
    if record is None:
        return "BLOCKED", ["PRESERVATION_RECORD_UNREADABLE:" + error], {}
    if record.get("preservation_schema") != RECORD_SCHEMA:
        return "BLOCKED", ["PRESERVATION_SCHEMA_UNEXPECTED:%s"
                           % record.get("preservation_schema")], {}

    states = implied_states(record.get("mirrors") or [])
    declared = record.get("acceptance_states") or {}
    for name in ACCEPTANCE_STATES:
        if name not in declared:
            findings.append("PRESERVATION_ACCEPTANCE_STATE_MISSING:%s" % name)
        elif declared[name] != states.get(name):
            findings.append("PRESERVATION_ACCEPTANCE_STATE_DOES_NOT_MATCH_THE_MIRRORS:%s"
                            % name)
        if name not in (record.get("acceptance_definitions") or {}):
            findings.append("PRESERVATION_ACCEPTANCE_DEFINITION_MISSING:%s" % name)
    for name, value in declared.items():
        if value not in VERDICTS:
            findings.append("PRESERVATION_ACCEPTANCE_STATE_UNKNOWN:%s:%s" % (name, value))

    # One mirror that holds the bytes does not make the preservation complete.
    completeness = record.get("preservation_completeness")
    if completeness not in VERDICTS:
        findings.append("PRESERVATION_COMPLETENESS_STATE_UNKNOWN:%s" % completeness)
    elif completeness == "MATCH" and any(value != "MATCH" for value in states.values()):
        findings.append("PRESERVATION_COMPLETENESS_CLAIMED_WITHOUT_ALL_ACCEPTANCES")
    elif completeness != "MATCH" and all(value == "MATCH" for value in states.values()):
        findings.append("PRESERVATION_COMPLETENESS_UNDERCLAIMED")

    for mirror in record.get("mirrors") or []:
        name = str(mirror.get("name"))
        for field in ("last_successful_retrieval", "last_verified_at"):
            if field not in mirror:
                findings.append("PRESERVATION_MIRROR_TIMESTAMP_FIELD_MISSING:%s:%s"
                                % (name, field))
        if mirror.get("retrieval_status") == "MATCH" \
                and not mirror.get("last_successful_retrieval"):
            findings.append("PRESERVATION_MIRROR_RETRIEVED_WITHOUT_A_TIME:%s" % name)

    subject = record.get("subject") or {}
    publication, error = _load(publication_path)
    if publication is None:
        findings.append("PRESERVATION_PUBLICATION_RECORD_UNREADABLE:" + error)
    else:
        anchor = publication.get("anchor") or {}
        if anchor.get("sha256") != subject.get("sha256"):
            findings.append("PRESERVATION_SUBJECT_DOES_NOT_MATCH_THE_PUBLICATION")
        if anchor.get("size_bytes") != subject.get("size_bytes"):
            findings.append("PRESERVATION_SUBJECT_SIZE_DOES_NOT_MATCH_THE_PUBLICATION")

    for mirror in record.get("mirrors") or []:
        name = str(mirror.get("name"))
        for field in ("retrieval_status", "digest_status", "retention_policy_status"):
            if mirror.get(field) not in VERDICTS:
                findings.append("PRESERVATION_MIRROR_STATE_UNKNOWN:%s:%s" % (name, field))
        if mirror.get("retrieval_status") == "MATCH" and not mirror.get("observed_sha256"):
            findings.append("PRESERVATION_MIRROR_RETRIEVED_WITHOUT_A_DIGEST:%s" % name)
        if mirror.get("digest_status") == "MATCH" \
                and mirror.get("observed_sha256") != subject.get("sha256"):
            findings.append("PRESERVATION_MIRROR_DIGEST_DOES_NOT_MATCH_THE_SUBJECT:%s" % name)

    if findings:
        return "MISMATCH", findings, states
    if "INDETERMINATE" in states.values():
        return "INDETERMINATE", findings, states
    return "MATCH", findings, states


def check_mirrors(record_path: Path) -> tuple:
    """Fetch every mirror and compare the bytes with the record.

    Return (status, findings). A mirror that cannot be reached leaves the
    state of that mirror undecided and is not a failure of the mirror.
    """
    findings = []
    record, error = _load(record_path)
    if record is None:
        return "BLOCKED", ["PRESERVATION_RECORD_UNREADABLE:" + error]
    subject = record.get("subject") or {}
    checked = 0
    for mirror in record.get("mirrors") or []:
        name = str(mirror.get("name"))
        url = str(mirror.get("retrieval_url") or "")
        if not url:
            findings.append("PRESERVATION_MIRROR_HAS_NO_ADDRESS:%s" % name)
            continue
        status, content_type, body = fetch_bytes(url)
        if status != 200:
            reason = body.decode("utf-8", "replace").strip().replace("\n", " ")[:160]
            findings.append("PRESERVATION_MIRROR_UNREACHABLE:%s:%d:%s"
                            % (name, status, reason or type(body).__name__))
            continue
        checked += 1
        digest = hashlib.sha256(body).hexdigest()
        if digest != mirror.get("observed_sha256"):
            findings.append("PRESERVATION_MIRROR_SERVES_OTHER_BYTES:%s" % name)
        if digest != subject.get("sha256"):
            findings.append("PRESERVATION_MIRROR_DOES_NOT_MATCH_THE_SUBJECT:%s" % name)
        if len(body) != mirror.get("observed_size_bytes"):
            findings.append("PRESERVATION_MIRROR_SIZE_CHANGED:%s" % name)
        else:
            findings.append("PRESERVATION_MIRROR_HOLDS_THE_BYTES:%s" % name)
        findings.append("PRESERVATION_MIRROR_CONTENT_TYPE:%s:%s" % (name, content_type))
    if not checked:
        findings.append("PRESERVATION_MIRROR_NOT_CHECKED")
        return "INDETERMINATE", findings
    if any(item.startswith("PRESERVATION_MIRROR_SERVES_OTHER")
           or item.startswith("PRESERVATION_MIRROR_DOES_NOT_MATCH")
           or item.startswith("PRESERVATION_MIRROR_SIZE_CHANGED")
           for item in findings):
        return "MISMATCH", findings
    return "MATCH", findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-11B internal check of the preservation mirrors.")
    parser.add_argument("--record", help="path of the record of the mirrors")
    parser.add_argument("--publication", help="path of the publication record")
    parser.add_argument("--check-mirrors", action="store_true",
                        help="fetch the mirrors and compare the bytes they hold")
    args = parser.parse_args()

    record_path = Path(args.record) if args.record else (BASE / RECORD_REL)
    publication_path = Path(args.publication) if args.publication else (BASE / PUBLICATION_REL)

    status, findings, states = check(record_path, publication_path)
    print("PRESERVATION_MIRRORS=%s" % status)
    for name in ACCEPTANCE_STATES:
        print("  ACCEPTANCE %-30s %s" % (name, states.get(name, "INDETERMINATE")))
    record, _error = _load(record_path)
    print("PRESERVATION_COMPLETENESS=%s" % (
        (record or {}).get("preservation_completeness", "INDETERMINATE")))
    for mirror in (record or {}).get("mirrors") or []:
        print("  LAST_SUCCESSFUL_RETRIEVAL %-24s %s"
              % (mirror.get("name"), mirror.get("last_successful_retrieval")))
        print("  LAST_VERIFIED_AT %-33s %s"
              % (mirror.get("name"), mirror.get("last_verified_at")))
    print("  MIRROR_MATCH_IS_NOT_A_PRESERVATION_GUARANTEE:A retention policy "
          "that answers today does not make a future retrieval certain.")
    for finding in findings:
        print("  " + finding)

    if args.check_mirrors:
        mirror_status, mirror_findings = check_mirrors(record_path)
        print("PRESERVATION_MIRROR_BYTES=%s" % mirror_status)
        for finding in mirror_findings:
            print("  " + finding)
        if mirror_status == "MISMATCH":
            status = "MISMATCH"
        elif mirror_status == "BLOCKED":
            status = "BLOCKED"

    print("VERIFICATION_STATUS=%s" % status)
    code = {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 0, "BLOCKED": 3}[status]
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
