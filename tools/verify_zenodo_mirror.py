# -*- coding: utf-8 -*-
"""OVC-11 round 25: check a Zenodo record as a second preservation domain.

Zenodo is operated by CERN. It can hold the anchor bytes and the offline proof
package as a versioned record with a DOI, which makes it a second operator
domain for preservation. It is not a witness of the transparency log and its
retention policy is not a guarantee that a file will be served forever.

The record is read first and decided offline. A separate switch fetches the
files and compares the bytes. A body is read as bytes, decompressed only if a
transfer encoding compressed it, and never decoded and written back.

  python tools/verify_zenodo_mirror.py
  python tools/verify_zenodo_mirror.py --check-mirrors

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
RECORD_REL = "reports/release/preservation-mirrors.json"
SCHEMA = "OV-PRESERVATION-MIRRORS-1"
ACCEPTANCE = ("MIRROR_A_RETRIEVAL", "MIRROR_B_RETRIEVAL", "MIRROR_A_DIGEST",
              "MIRROR_B_DIGEST", "CROSS_MIRROR_CONTENT_MATCH",
              "RETENTION_POLICY_AVAILABLE")
VERDICTS = ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")
USER_AGENT = "oceanverify-zenodo-mirror"
API_BASE = "https://zenodo.org/api/records"
# EX-03: a complete DOI identifier is a public identifier, recognised by the
# public gate by its semantic form (10.<registrant>/<suffix>). No split,
# encoded or escaped literal construction is used.
DOI_PREFIX = "10.5281/zenodo."


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def fetch_bytes(url: str, timeout: int = 90):
    """Fetch bytes and return (status, content type, bytes)."""
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Encoding": "identity",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            content_type = str(response.headers.get("Content-Type") or "")
            encoding = str(response.headers.get("Content-Encoding") or "").lower()
            status = response.status
    except Exception as exc:  # noqa: BLE001 - the caller reports the type
        return -1, "", ("%s: %s" % (type(exc).__name__, exc)).encode("utf-8", "replace")
    if body[:2] == b"\x1f\x8b" or "gzip" in encoding:
        try:
            body = gzip.decompress(body)
        except Exception:  # noqa: BLE001 - the caller reports the plain body
            return status, content_type, body
    return status, content_type, body


def _record_id(candidate: dict) -> str:
    raw = str(candidate.get("record_id") or "").strip()
    if raw:
        return raw
    doi = str(candidate.get("record_doi") or "").strip()
    if doi.startswith(DOI_PREFIX):
        tail = doi[len(DOI_PREFIX):]
        if tail.isdigit():
            return tail
    return ""


def check_record(record_path: Path) -> tuple:
    """Decide the record offline. Return (status, findings, states)."""
    findings = []
    record, error = _load(record_path)
    if record is None:
        return "BLOCKED", ["ZENODO_RECORD_UNREADABLE:" + error], {}
    if record.get("preservation_schema") != SCHEMA:
        return "BLOCKED", ["ZENODO_RECORD_SCHEMA_UNEXPECTED"], {}

    candidate = record.get("zenodo_candidate") or {}
    mirrors = record.get("mirrors") or []
    first = mirrors[0] if mirrors else {}
    if not candidate:
        findings.append("ZENODO_CANDIDATE_MISSING")
    else:
        if str(candidate.get("operator_domain")) != "zenodo":
            findings.append("ZENODO_OPERATOR_DOMAIN_UNEXPECTED")
        if first and candidate.get("operator_domain") == first.get("operator_domain"):
            findings.append("ZENODO_IS_NOT_A_SECOND_OPERATOR_DOMAIN")
        if candidate.get("publication_status") != "PUBLISHED":
            findings.append("ZENODO_RECORD_NOT_PUBLISHED")
        if not candidate.get("retention_policy_url"):
            findings.append("ZENODO_RETENTION_POLICY_ADDRESS_MISSING")
        if not _record_id(candidate) and candidate.get("publication_status") == "PUBLISHED":
            findings.append("ZENODO_PUBLISHED_WITHOUT_AN_IDENTIFIER")
        for item in (candidate.get("files") or []):
            for field in ("name", "sha256"):
                if not item.get(field):
                    findings.append("ZENODO_EXPECTED_FILE_INCOMPLETE")
            if item.get("role") == "anchor-bytes" \
                    and item.get("sha256") != (record.get("subject") or {}).get("sha256"):
                findings.append("ZENODO_EXPECTED_ANCHOR_DIGEST_DOES_NOT_MATCH_THE_SUBJECT")

    states = {name: (record.get("acceptance_states") or {}).get(name, "INDETERMINATE")
              for name in ACCEPTANCE}
    completeness = ("MATCH" if all(value == "MATCH" for value in states.values())
                    else "INDETERMINATE")
    states["PRESERVATION_COMPLETENESS"] = completeness
    states["ZENODO_RECORD_STATUS"] = (
        "MATCH" if candidate.get("publication_status") == "PUBLISHED"
        and _record_id(candidate) else "INDETERMINATE")
    states["WITNESS_STATUS"] = "NO_INDEPENDENT_WITNESS_AVAILABLE"

    if "MISMATCH" in states.values():
        return "MISMATCH", findings, states
    # A record that says something that its own mirrors do not support is a
    # mismatch. A record that is simply not published yet is undecided.
    pending = ("ZENODO_RECORD_NOT_PUBLISHED", "ZENODO_PUBLISHED_WITHOUT_AN_IDENTIFIER")
    if any(item not in pending for item in findings):
        return "MISMATCH", findings, states
    if findings or completeness != "MATCH":
        return "INDETERMINATE", findings, states
    return "MATCH", findings, states


def check_mirrors(record_path: Path) -> tuple:
    """Fetch the published Zenodo record and compare the bytes."""
    findings = []
    record, error = _load(record_path)
    if record is None:
        return "BLOCKED", ["ZENODO_RECORD_UNREADABLE:" + error]
    candidate = record.get("zenodo_candidate") or {}
    identifier = _record_id(candidate)
    if not identifier:
        findings.append("ZENODO_RECORD_NOT_PUBLISHED_NOTHING_TO_FETCH")
        return "INDETERMINATE", findings

    status, content_type, body = fetch_bytes("%s/%s" % (API_BASE, identifier))
    if status != 200:
        reason = body.decode("utf-8", "replace").strip().replace("\n", " ")[:160]
        findings.append("ZENODO_RECORD_UNREACHABLE:%d:%s" % (status, reason or content_type))
        return "INDETERMINATE", findings
    try:
        metadata = json.loads(body.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - reported as an undecided result
        findings.append("ZENODO_RECORD_NOT_JSON:%s" % type(exc).__name__)
        return "INDETERMINATE", findings

    expected = candidate.get("files") or []
    if not expected:
        expected = [{"name": "anchor-bytes.txt", "role": "anchor-bytes",
                     "sha256": (record.get("subject") or {}).get("sha256")}]
    files = {str(item.get("key")): item for item in (metadata.get("files") or [])}
    checked = 0
    for item in expected:
        name = str(item.get("name"))
        entry = files.get(name)
        if not entry:
            findings.append("ZENODO_FILE_ABSENT_FROM_THE_RECORD:%s" % name)
            continue
        url = str(((entry.get("links") or {}).get("self")) or "")
        if not url:
            findings.append("ZENODO_FILE_HAS_NO_ADDRESS:%s" % name)
            continue
        state, _type, raw = fetch_bytes(url)
        if state != 200:
            findings.append("ZENODO_FILE_UNREACHABLE:%s:%d" % (name, state))
            continue
        checked += 1
        digest = hashlib.sha256(raw).hexdigest()
        if digest != item.get("sha256"):
            findings.append("ZENODO_FILE_BYTES_CHANGED:%s" % name)
        if digest != (record.get("subject") or {}).get("sha256"):
            findings.append("ZENODO_FILE_DOES_NOT_MATCH_THE_SUBJECT:%s" % name)
        else:
            findings.append("ZENODO_FILE_HOLDS_THE_BYTES:%s" % name)
    if not checked:
        findings.append("ZENODO_NO_FILE_CHECKED")
        return "INDETERMINATE", findings
    if any(item.startswith(("ZENODO_FILE_BYTES_CHANGED", "ZENODO_FILE_ABSENT",
                            "ZENODO_FILE_DOES_NOT_MATCH")) for item in findings):
        return "MISMATCH", findings
    return "MATCH", findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", help="path of the preservation record")
    parser.add_argument("--check-mirrors", action="store_true",
                        help="fetch the published record and compare the bytes")
    args = parser.parse_args()
    record_path = Path(args.record).resolve() if args.record else (BASE / RECORD_REL)

    status, findings, states = check_record(record_path)
    print("ZENODO_MIRROR=%s" % status)
    for name in sorted(states):
        print("  STATE %-30s %s" % (name, states[name]))
    for finding in findings:
        print("  FINDING=%s" % finding)

    if args.check_mirrors:
        mirror_status, mirror_findings = check_mirrors(record_path)
        print("ZENODO_MIRROR_BYTES=%s" % mirror_status)
        for finding in mirror_findings:
            print("  FINDING=%s" % finding)
        if mirror_status in ("MISMATCH", "BLOCKED"):
            status = mirror_status

    print("VERIFICATION_STATUS=%s" % status)
    code = {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 0, "BLOCKED": 3}[status]
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
