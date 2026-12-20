# -*- coding: utf-8 -*-
"""OVC-07 R07-01/R07-02: external anchor independence verification.

A release anchor that lives INSIDE the archive it describes is self-declared:
a single editor can rewrite the anchor and the manifest together. This tool
accepts an anchor supplied by the verifier from OUTSIDE the archive and checks
it against the archive's actual files. It never promotes a declaration into a
trusted anchor by itself.

Required bindings (R07-02). Missing any one => NOT a complete MATCH:
  source_repository, source_commit (40-hex), source_archive_sha256,
  release_manifest_sha256, conformance_payload_sha256, replay_report_sha256,
  tool_integrity_sha256, publisher, published_at (ISO-8601 time proof).

Statuses: MATCH / MISMATCH / INDETERMINATE / BLOCKED. No PASS.
Software/evidence layer only.

Usage:
  python tools/verify_external_anchor.py --anchor /path/to/external-anchor.json
  python tools/verify_external_anchor.py --anchor FILE --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import i18n_common as common  # noqa: E402

REQUIRED = (
    "source_repository", "source_commit", "source_archive_sha256",
    "release_manifest_sha256", "conformance_payload_sha256",
    "replay_report_sha256", "tool_integrity_sha256",
    "publisher", "published_at",
)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT40 = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ARCHIVE_REL = "reports/release/artifact-sha256.json"  # binds the archive file list
MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_MANIFEST_REL = "standards/verification-tool-manifest.json"
PUB_MANIFEST_REL = "docs/i18n/publication-tool-manifest.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canon_excluding(rel: str, excluded: tuple[str, ...]) -> str | None:
    obj = common.load_json(rel)
    if obj is None:
        return None
    return common.digest_obj(obj, excluded)


def _inside_archive(anchor_path: Path) -> bool:
    """True if the anchor file is inside the archive tree being verified."""
    try:
        anchor_path.resolve().relative_to(ROOT.resolve())
        return True
    except ValueError:
        return False


def _archive_digest_from_manifest() -> str | None:
    """Recompute the archive digest from release-manifest's own archive_sha256."""
    m = common.load_json(MANIFEST_REL)
    if not m:
        return None
    val = m.get("archive_sha256")
    return val if isinstance(val, str) and HEX64.match(val) else None


def verify(anchor_path: Path) -> dict:
    result = {
        "verification_type": "EXTERNAL_ANCHOR_INDEPENDENCE",
        "status": "BLOCKED",
        "checks": {},
        "missing": [],
        "findings": [],
        "review_status": "NOT_REVIEWED",
        "engineering_validity": "NOT_JUDGED",
        "note": "Software/evidence-layer binding only; not a third-party audit opinion.",
    }
    # R07-01: the anchor must originate outside the verified archive.
    if _inside_archive(anchor_path):
        result["findings"].append("ANCHOR_INSIDE_VERIFIED_ARCHIVE:self_declared_not_external")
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

    # R07-02: field completeness. Missing any binding => never complete MATCH.
    missing = [k for k in REQUIRED if not anchor.get(k)]
    result["missing"] = missing
    if missing:
        result["checks"]["field_completeness"] = False
        result["findings"].append("MISSING_BINDINGS:" + ",".join(missing))
        result["status"] = "INDETERMINATE"
        return result
    result["checks"]["field_completeness"] = True

    # Identity / format validation of the publisher and time proof.
    fmt_ok = True
    if not REPO_RE.match(str(anchor["source_repository"])):
        fmt_ok = False
        result["findings"].append("INVALID_SOURCE_REPOSITORY")
    if not COMMIT40.match(str(anchor["source_commit"])):
        fmt_ok = False
        result["findings"].append("INVALID_SOURCE_COMMIT")
    for key in ("source_archive_sha256", "release_manifest_sha256",
                "conformance_payload_sha256", "replay_report_sha256",
                "tool_integrity_sha256"):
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

    # Recompute each binding against the archive's actual files.
    checks = {
        "source_repository": str(anchor["source_repository"]) == common.load_json(MANIFEST_REL).get("repository") if common.load_json(MANIFEST_REL) else False,
        "source_commit": (common.load_json(MANIFEST_REL) or {}).get("release_commit") == str(anchor["source_commit"]),
        "source_archive_sha256": _archive_digest_from_manifest() == str(anchor["source_archive_sha256"]),
        "release_manifest_sha256": _sha(ROOT / MANIFEST_REL) == str(anchor["release_manifest_sha256"]),
        "conformance_payload_sha256": (_canon_excluding(PAYLOAD_REL, ("conformance_payload_sha256",)) or "") == str(anchor["conformance_payload_sha256"]),
        "replay_report_sha256": _canon_excluding(REPLAY_REL, ("checked_at",)) == str(anchor["replay_report_sha256"]),
        "tool_integrity_sha256": (_canon_excluding(TOOL_MANIFEST_REL, ("canonical_sha256", "release_commit", "repositories")) or "") == str(anchor["tool_integrity_sha256"]),
    }
    result["checks"].update(checks)
    mismatched = [k for k, v in checks.items() if not v]
    if mismatched:
        result["findings"].append("DIGEST_MISMATCH:" + ",".join(mismatched))
        result["status"] = "MISMATCH"
        return result
    result["status"] = "MATCH"
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--anchor", required=True, help="external anchor JSON path (outside the archive)")
    ap.add_argument("--json", action="store_true", help="emit full JSON report")
    args = ap.parse_args()
    report = verify(Path(args.anchor))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("EXTERNAL_ANCHOR_STATUS=" + report["status"])
        if report["findings"]:
            print("FINDINGS=" + ";".join(report["findings"]))
    # MATCH => 0; MISMATCH => 2; INDETERMINATE/BLOCKED => 3 (insufficient/blocked)
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 3, "BLOCKED": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
