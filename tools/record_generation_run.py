# -*- coding: utf-8 -*-
"""OVC-11 round 31 (R31-01): record one release-chain generation run.

This is a lightweight, observable execution record. It fixes what was read,
what was written and when, so a third party can compare the recorded facts with
the public files. It is deliberately NOT in PUBLISHED_FILES: a record that
contains digests of the publication manifest cannot be an input to that same
manifest without forming a digest cycle.

R31-01: the two commit roles are separate fields, so the commit-role confusion
resolved in rounds 28/29 cannot reappear here. `contract_source_commit` is the
tree the rule contract came from; `release_source_commit` is the complete source
tree the published package was built from. They may be equal, but only when one
commit really carries both roles and that fact is stated, never by collapsing
the fields into one.

Time fields are executor-supplied observations in UTC ISO 8601 with a Z suffix.
They are not RFC 3161 time stamps and are not trusted time evidence.

BOUNDARY (see verify/ATOMIC_GENERATION.md): the record proves only the recorded
execution facts and their internal consistency. It cannot, by itself, prove
that no other writer existed. `concurrency_observation` stays NOT_OBSERVED
unless an independent concurrency observation is actually made. A MATCH here
is a record-layer verdict, never engineering validity, publisher trust or an
independent audit.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Standard library only. No network, no credentials.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from atomic_write import atomic_write_bytes  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
RUN_REL = "reports/generation/generation-run.json"
MANIFEST_REL = "docs/i18n/publication-tool-manifest.json"
SCHEMA = "OV-GENERATION-RUN-2"
STATES = ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SHA1 = re.compile(r"^[0-9a-f]{40}$")


def _sha(rel: str, base: Path = BASE) -> str:
    return hashlib.sha256((base / rel).read_bytes()).hexdigest()


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _render(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _load(base: Path = BASE) -> dict | None:
    path = base / RUN_REL
    if not path.exists():
        return None
    try:
        return json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def evaluate(base: Path = BASE, rec: dict | None = None) -> tuple[str, list[str]]:
    """Read-only verdict on a recorded run's internal consistency.

    When `rec` is supplied the verdict is computed for that object (used by
    `finish` before the record is written); otherwise the on-disk record is
    read. `verification_status` itself only needs to be one of the four
    states, so a placeholder is enough while evaluating a finished record.
    """
    if rec is None:
        rec = _load(base)
    findings: list[str] = []
    if rec is None:
        return "INDETERMINATE", ["GENERATION_RUN_RECORD_MISSING_OR_UNREADABLE"]
    if rec.get("schema") != SCHEMA:
        return "BLOCKED", ["GENERATION_RUN_SCHEMA_UNSUPPORTED"]

    required = ("run_id", "contract_source_commit", "release_source_commit",
                "input_manifest_sha256", "generation_started_at",
                "generation_completed_at", "output_manifest_sha256",
                "verification_status", "concurrency_observation")
    for key in required:
        if key not in rec:
            findings.append("GENERATION_RUN_FIELD_MISSING:" + key)

    for key in ("contract_source_commit", "release_source_commit"):
        value = rec.get(key)
        if value is not None and not (isinstance(value, str) and SHA1.match(value)):
            findings.append("GENERATION_RUN_BAD_COMMIT:" + key)
    if "source_commit" in rec or "source_commit_role" in rec:
        findings.append("GENERATION_RUN_LEGACY_SINGLE_COMMIT_FIELDS")

    for key in ("input_manifest_sha256", "output_manifest_sha256"):
        value = rec.get(key)
        if value is not None and not (isinstance(value, str) and HEX64.match(value)):
            findings.append("GENERATION_RUN_BAD_DIGEST:" + key)

    started, completed = rec.get("generation_started_at"), rec.get("generation_completed_at")
    if started and completed:
        try:
            s = _dt.datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ")
            c = _dt.datetime.strptime(completed, "%Y-%m-%dT%H:%M:%SZ")
            if c < s:
                findings.append("GENERATION_RUN_TIME_ORDER_INVALID")
        except ValueError:
            findings.append("GENERATION_RUN_TIMESTAMP_FORMAT_INVALID")
    else:
        findings.append("GENERATION_RUN_INCOMPLETE")

    if rec.get("verification_status") not in STATES:
        findings.append("GENERATION_RUN_STATUS_OUTSIDE_FOUR_STATES")
    if rec.get("concurrency_observation") != "NOT_OBSERVED":
        findings.append("GENERATION_RUN_UNSUPPORTED_CONCURRENCY_CLAIM")
    if rec.get("input_manifest_sha256") == rec.get("output_manifest_sha256"):
        findings.append("GENERATION_RUN_INPUT_EQUALS_OUTPUT")

    # The output digest is compared with the actual bytes on disk. A stale
    # record is a mismatch, not an excuse to rewrite history silently.
    try:
        if rec.get("output_manifest_sha256") != _sha(MANIFEST_REL, base):
            findings.append("GENERATION_RUN_OUTPUT_DIGEST_STALE")
    except OSError:
        findings.append("GENERATION_RUN_MANIFEST_UNREADABLE")

    if findings:
        return "MISMATCH" if any(f.startswith("GENERATION_RUN_") for f in findings) else "INDETERMINATE", findings
    return "MATCH", findings


def begin(run_id: str, contract_commit: str, release_commit: str,
          base: Path = BASE) -> dict:
    rec = {
        "schema": SCHEMA,
        "run_id": run_id,
        "contract_source_commit": contract_commit,
        "release_source_commit": release_commit,
        "commit_role_note": (
            "The two roles are separate fields. They may hold the same commit "
            "only when one commit genuinely carries both roles; equality is "
            "never used to collapse or infer a role."),
        "time_record_nature": (
            "Executor-supplied UTC ISO 8601 observations, not RFC 3161 time "
            "stamps and not trusted time evidence."),
        "input_manifest_sha256": _sha(MANIFEST_REL, base),
        "generation_started_at": _now(),
        "generation_completed_at": None,
        "output_manifest_sha256": None,
        "verification_status": "INDETERMINATE",
        "concurrency_observation": "NOT_OBSERVED",
        "boundary": (
            "Record-layer evidence only. Proves the recorded execution facts "
            "and their internal consistency; does not prove physical single "
            "writer, engineering validity, publisher trust or independent audit."),
    }
    atomic_write_bytes(base / RUN_REL, _render(rec))
    return rec


def finish(base: Path = BASE) -> tuple[str, list[str]]:
    rec = _load(base)
    if rec is None or rec.get("schema") != SCHEMA:
        raise SystemExit("GENERATION_RUN_BEGIN_REQUIRED")
    rec["generation_completed_at"] = _now()
    rec["output_manifest_sha256"] = _sha(MANIFEST_REL, base)
    rec["verification_status"] = "INDETERMINATE"  # legal placeholder while judging
    status, findings = evaluate(base, rec=rec)
    rec["verification_status"] = status
    atomic_write_bytes(base / RUN_REL, _render(rec))
    return status, findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=("begin", "finish", "check"))
    ap.add_argument("--run-id")
    ap.add_argument("--contract-source-commit")
    ap.add_argument("--release-source-commit")
    args = ap.parse_args()

    if args.action == "begin":
        if not args.run_id or not args.contract_source_commit or not args.release_source_commit:
            ap.error("begin requires --run-id, --contract-source-commit and --release-source-commit")
        rec = begin(args.run_id, args.contract_source_commit, args.release_source_commit)
        print("GENERATION_RUN=INDETERMINATE")
        print("  run_id=%s" % rec["run_id"])
        print("  contract_source_commit=%s" % rec["contract_source_commit"])
        print("  release_source_commit=%s" % rec["release_source_commit"])
        print("  input_manifest_sha256=%s" % rec["input_manifest_sha256"])
        return 0
    if args.action == "finish":
        status, findings = finish()
        print("GENERATION_RUN=%s" % status)
        rec = _load() or {}
        print("  run_id=%s" % rec.get("run_id", ""))
        print("  output_manifest_sha256=%s" % rec.get("output_manifest_sha256", ""))
        print("  concurrency_observation=%s" % rec.get("concurrency_observation", ""))
        for f in findings:
            print("  FINDING " + f)
        return 0 if status == "MATCH" else 2
    status, findings = evaluate()
    print("GENERATION_RUN=%s" % status)
    for f in findings:
        print("  FINDING " + f)
    return 0 if status == "MATCH" else 2


if __name__ == "__main__":
    raise SystemExit(main())
