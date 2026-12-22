# -*- coding: utf-8 -*-
"""OVC-08: external release anchor (OV-EXTERNAL-ANCHOR-2).

Two independent sources are bound in one anchor:

  Source A - the reproduced content
    the published archive of one pinned commit;
  Source B - the evidence baseline
    a second, pinned commit that carries the published records and the
    per-file tree manifest.

Both commits are full 40-hex identifiers and never follow a moving branch, so
a verifier can obtain both sides independently and confirm that the baseline
is the published one rather than a local working tree. An anchor that lives
inside the archive it describes is self-declared and is never accepted as a
trusted anchor, so the anchor is meant to be published outside that archive.

Modes:
  python tools/verify_external_anchor.py --generate \
      --source-commit <sha> --baseline-commit <sha> \
      --publisher "<name>" --published-at "<iso8601>" [--out <path>]
  python tools/verify_external_anchor.py --anchor <file> [--json]

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_git  # noqa: E402

ANCHOR_SCHEMA = "OV-EXTERNAL-ANCHOR-2"
DEFAULT_REPOSITORY = "SINOSHOP-OPEN/oceanverify-engine"

# The join manifest and its bootstrap tool are optional bindings. They are
# read from the baseline tree, where they were mirrored, so that an anchor
# that names their digests can be checked against the objects of a commit
# instead of against the file that happens to sit on disk.
JOIN_MANIFEST_REL = "registry/agent-executions/join-manifest.json"
JOIN_TOOL_REL = "registry/agent-executions/join.py"
OPTIONAL_DIGEST_BINDINGS = ("join_manifest_sha256", "join_tool_sha256")

REQUIRED = (
    "source_repository", "source_commit", "source_archive_sha256",
    "source_content_tree_sha256",
    "baseline_repository", "baseline_commit", "baseline_content_tree_sha256",
    "source_tree_manifest_sha256",
    "release_manifest_sha256", "conformance_payload_sha256",
    "replay_report_sha256", "tool_integrity_sha256",
    "publisher", "published_at",
)

HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT40 = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_MANIFEST_REL = "standards/verification-tool-manifest.json"
TREE_MANIFEST_REL = "reports/release/source-tree-manifest.json"


def canonical_digest(obj, excluded=()):
    body = {k: v for k, v in obj.items() if k not in excluded}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_at(commit: str, rel: str):
    blob = release_git.show_bytes(commit, rel)
    if blob is None:
        return None
    try:
        return json.loads(blob.decode("utf-8"))
    except Exception:  # noqa: BLE001 - reported by the caller
        return None


def _canonical_at(commit: str, rel: str, excluded) -> str | None:
    obj = _json_at(commit, rel)
    if obj is None:
        return None
    return canonical_digest(obj, excluded)


def _raw_at(commit: str, rel: str) -> str | None:
    blob = release_git.show_bytes(commit, rel)
    if blob is None:
        return None
    return _sha_bytes(blob)


def compute_bindings(source_commit: str, baseline_commit: str) -> tuple:
    """Compute every digest the anchor binds, from the git objects."""
    values = {}
    missing = []

    source_tree = release_git.content_tree_at(source_commit)
    if source_tree is None:
        missing.append("source_content_tree_sha256")
    else:
        values["source_content_tree_sha256"] = source_tree["tree_sha256"]

    baseline_tree = release_git.content_tree_at(baseline_commit)
    if baseline_tree is None:
        missing.append("baseline_content_tree_sha256")
    else:
        values["baseline_content_tree_sha256"] = baseline_tree["tree_sha256"]

    manifest = _json_at(baseline_commit, MANIFEST_REL)
    if manifest is None:
        missing.append("release_manifest_sha256")
    else:
        values["source_archive_sha256"] = manifest.get("archive_sha256")
        values["release_manifest_sha256"] = _raw_at(baseline_commit, MANIFEST_REL)

    tree_manifest_sha = _raw_at(baseline_commit, TREE_MANIFEST_REL)
    if tree_manifest_sha is None:
        missing.append("source_tree_manifest_sha256")
    else:
        values["source_tree_manifest_sha256"] = tree_manifest_sha

    payload = _canonical_at(baseline_commit, PAYLOAD_REL, ("conformance_payload_sha256",))
    if payload is None:
        missing.append("conformance_payload_sha256")
    else:
        values["conformance_payload_sha256"] = payload

    replay = _canonical_at(baseline_commit, REPLAY_REL, ("checked_at",))
    if replay is None:
        missing.append("replay_report_sha256")
    else:
        values["replay_report_sha256"] = replay

    join_manifest = _raw_at(baseline_commit, JOIN_MANIFEST_REL)
    if join_manifest is not None:
        values["join_manifest_sha256"] = join_manifest
    join_tool = _raw_at(baseline_commit, JOIN_TOOL_REL)
    if join_tool is not None:
        values["join_tool_sha256"] = join_tool

    tool = _canonical_at(baseline_commit, TOOL_MANIFEST_REL,
                         ("canonical_sha256", "release_commit", "repositories"))
    if tool is None:
        missing.append("tool_integrity_sha256")
    else:
        values["tool_integrity_sha256"] = tool

    return values, missing


def generate(source_commit: str, baseline_commit: str, source_repository: str,
             baseline_repository: str, publisher: str, published_at: str,
             out: Path) -> int:
    if not release_git.commit_exists(source_commit):
        print("EXTERNAL_ANCHOR=INDETERMINATE")
        print("SOURCE_COMMIT_NOT_AVAILABLE:" + str(source_commit))
        return 3
    if not release_git.commit_exists(baseline_commit):
        print("EXTERNAL_ANCHOR=INDETERMINATE")
        print("BASELINE_COMMIT_NOT_AVAILABLE:" + str(baseline_commit))
        return 3
    values, missing = compute_bindings(source_commit, baseline_commit)
    if missing:
        print("EXTERNAL_ANCHOR=INDETERMINATE")
        print("BINDINGS_NOT_COMPUTABLE:" + ",".join(missing))
        return 3
    anchor = {
        "anchor_schema": ANCHOR_SCHEMA,
        "source_repository": source_repository,
        "source_commit": str(source_commit),
        "baseline_repository": baseline_repository,
        "baseline_commit": str(baseline_commit),
        "publisher": publisher,
        "published_at": published_at,
    }
    anchor.update(values)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(anchor, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    print("EXTERNAL_ANCHOR_WRITTEN=" + str(out))
    print("SOURCE_CONTENT_TREE=" + str(anchor.get("source_content_tree_sha256")))
    print("BASELINE_CONTENT_TREE=" + str(anchor.get("baseline_content_tree_sha256")))
    return 0


def _inside_repository(anchor_path: Path) -> bool:
    """True if the anchor file sits inside the tree it describes."""
    try:
        anchor_path.resolve().relative_to(release_git.BASE.resolve())
        return True
    except ValueError:
        return False


def verify(anchor_path: Path) -> dict:
    result = {
        "verification_type": "EXTERNAL_ANCHOR_BINDING",
        "anchor_schema_expected": ANCHOR_SCHEMA,
        "status": "BLOCKED",
        "checks": {},
        "missing": [],
        "findings": [],
        "review_status": "NOT_REVIEWED",
        "engineering_validity": "NOT_JUDGED",
        "note": ("Software and evidence layer only. The publisher identity is "
                 "recorded, never verified: a matching digest is not evidence "
                 "of a trustworthy publisher."),
    }
    # An anchor inside the tree it describes is self-declared: a single editor
    # can rewrite the anchor and the records together. It proves nothing about
    # independence and is therefore refused.
    if _inside_repository(anchor_path):
        result["findings"].append(
            "ANCHOR_INSIDE_VERIFIED_ARCHIVE:self_declared_not_external")
        result["checks"]["external_origin"] = False
        result["status"] = "BLOCKED"
        return result
    result["checks"]["external_origin"] = True
    if not anchor_path.is_file():
        result["findings"].append("ANCHOR_FILE_UNAVAILABLE")
        result["status"] = "INDETERMINATE"
        return result
    try:
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        result["findings"].append("ANCHOR_INVALID:" + type(exc).__name__)
        result["status"] = "INDETERMINATE"
        return result
    if not isinstance(anchor, dict):
        result["findings"].append("ANCHOR_NOT_OBJECT")
        result["status"] = "INDETERMINATE"
        return result

    schema = str(anchor.get("anchor_schema", ""))
    if schema and schema != ANCHOR_SCHEMA:
        result["findings"].append("ANCHOR_SCHEMA_UNEXPECTED:" + schema)

    missing = [k for k in REQUIRED if not anchor.get(k)]
    result["missing"] = missing
    if missing:
        result["checks"]["field_completeness"] = False
        result["findings"].append("MISSING_BINDINGS:" + ",".join(missing))
        result["status"] = "INDETERMINATE"
        return result
    result["checks"]["field_completeness"] = True

    fmt_ok = True
    for key in ("source_repository", "baseline_repository"):
        if not REPO_RE.match(str(anchor[key])):
            fmt_ok = False
            result["findings"].append("INVALID_REPOSITORY:" + key)
    for key in ("source_commit", "baseline_commit"):
        if not COMMIT40.match(str(anchor[key])):
            fmt_ok = False
            result["findings"].append("INVALID_COMMIT:" + key)
    for key in ("source_archive_sha256", "source_content_tree_sha256",
                "baseline_content_tree_sha256", "source_tree_manifest_sha256",
                "release_manifest_sha256", "conformance_payload_sha256",
                "replay_report_sha256", "tool_integrity_sha256"):
        if not HEX64.match(str(anchor[key])):
            fmt_ok = False
            result["findings"].append("INVALID_DIGEST:" + key)
    for key in OPTIONAL_DIGEST_BINDINGS:
        if key in anchor and anchor[key] is not None:
            if not HEX64.match(str(anchor[key])):
                fmt_ok = False
                result["findings"].append("INVALID_DIGEST:" + key)
    if not str(anchor["publisher"]).strip():
        fmt_ok = False
        result["findings"].append("EMPTY_PUBLISHER")
    try:
        datetime.fromisoformat(str(anchor["published_at"]).replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001
        fmt_ok = False
        result["findings"].append("INVALID_PUBLISHED_AT")
    result["checks"]["identity_and_time_format"] = fmt_ok
    if not fmt_ok:
        result["status"] = "INDETERMINATE"
        return result

    source_commit = str(anchor["source_commit"])
    baseline_commit = str(anchor["baseline_commit"])
    for commit, label in ((source_commit, "SOURCE"), (baseline_commit, "BASELINE")):
        if not release_git.commit_exists(commit):
            result["findings"].append(label + "_COMMIT_NOT_AVAILABLE")
            result["status"] = "INDETERMINATE"
            return result

    values, missing_digests = compute_bindings(source_commit, baseline_commit)
    if missing_digests:
        result["findings"].append("BINDINGS_NOT_COMPUTABLE:" + ",".join(missing_digests))
        result["status"] = "INDETERMINATE"
        return result

    mismatched = []
    for key in ("source_archive_sha256", "source_content_tree_sha256",
                "baseline_content_tree_sha256", "source_tree_manifest_sha256",
                "release_manifest_sha256", "conformance_payload_sha256",
                "replay_report_sha256", "tool_integrity_sha256"):
        bound = str(anchor[key]) == str(values.get(key))
        result["checks"][key] = bound
        if not bound:
            mismatched.append(key)
    # An optional binding that the anchor carries is checked against the
    # objects of the baseline commit. A binding that the anchor does not
    # carry is left open: it is not a failure of an earlier release, it is
    # the absence of a binding.
    for key in OPTIONAL_DIGEST_BINDINGS:
        if key not in anchor or anchor[key] is None:
            result["checks"][key] = None
            continue
        computed = values.get(key)
        if computed is None:
            result["checks"][key] = None
            result["findings"].append("BINDING_NOT_COMPUTABLE:" + key)
            continue
        bound = str(anchor[key]) == str(computed)
        result["checks"][key] = bound
        if not bound:
            mismatched.append(key)
    if mismatched:
        result["findings"].append("DIGEST_MISMATCH:" + ",".join(mismatched))
        result["status"] = "MISMATCH"
        return result
    result["status"] = "MATCH"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify the external release anchor.")
    parser.add_argument("--anchor", help="external anchor JSON path")
    parser.add_argument("--generate", action="store_true",
                        help="write an external anchor for publication")
    parser.add_argument("--source-commit", help="pinned commit of the published archive")
    parser.add_argument("--baseline-commit", help="pinned commit of the evidence baseline")
    parser.add_argument("--source-repository", default=DEFAULT_REPOSITORY)
    parser.add_argument("--baseline-repository", default=DEFAULT_REPOSITORY)
    parser.add_argument("--publisher", default="")
    parser.add_argument("--published-at", default="")
    parser.add_argument("--out", help="output path for --generate")
    parser.add_argument("--json", action="store_true", help="emit the full JSON report")
    args = parser.parse_args()

    if args.generate:
        if not args.source_commit or not args.baseline_commit:
            print("EXTERNAL_ANCHOR=INDETERMINATE")
            print("SOURCE_AND_BASELINE_COMMIT_REQUIRED")
            return 3
        published_at = args.published_at or datetime.now(timezone.utc).isoformat()
        out = Path(args.out) if args.out else (release_git.BASE / "reports" / "release" /
                                               "external-anchor.json")
        return generate(args.source_commit, args.baseline_commit,
                        args.source_repository, args.baseline_repository,
                        args.publisher or "SINOSHOP-OPEN", published_at, out)

    if not args.anchor:
        print("EXTERNAL_ANCHOR=INDETERMINATE")
        print("ANCHOR_REQUIRED")
        return 3
    report = verify(Path(args.anchor))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("EXTERNAL_ANCHOR_STATUS=" + report["status"])
        for finding in report["findings"]:
            print("FINDING=" + finding)
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 3, "BLOCKED": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
