"""OVC-07 R07-01/R07-02 external anchor independence negative tests (synthetic).

The anchor fixture is built at test time from the archive's real digests, then
written OUTSIDE the archive to represent a verifier-supplied external anchor.
No private content. No dependence on files outside this repository.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import i18n_common as common  # noqa: E402
import verify_external_anchor as vea  # noqa: E402

MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_REL = "standards/verification-tool-manifest.json"


def _sha(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def _canon(rel: str, excluded: tuple[str, ...]) -> str:
    obj = common.load_json(rel)
    return common.digest_obj(obj, excluded)


def _anchor() -> dict:
    m = common.load_json(MANIFEST_REL)
    return {
        "source_repository": m["repository"],
        "source_commit": m["release_commit"],
        "source_archive_sha256": m["archive_sha256"],
        "release_manifest_sha256": _sha(MANIFEST_REL),
        "conformance_payload_sha256": _canon(PAYLOAD_REL, ("conformance_payload_sha256",)),
        "replay_report_sha256": _canon(REPLAY_REL, ("checked_at",)),
        "tool_integrity_sha256": _canon(TOOL_REL, ("canonical_sha256", "release_commit", "repositories")),
        "publisher": "SINOSHOP-OPEN/independent-verifier",
        "published_at": "2026-12-20T18:00:00+08:00",
    }


def _run(tmp_path: Path, anchor: dict) -> dict:
    p = tmp_path / "external-anchor.json"
    p.write_text(json.dumps(anchor, ensure_ascii=False), encoding="utf-8")
    return vea.verify(p)


def test_positive_match(tmp_path):
    r = _run(tmp_path, _anchor())
    assert r["status"] == "MATCH"
    assert r["engineering_validity"] == "NOT_JUDGED"
    assert r["review_status"] == "NOT_REVIEWED"
    assert "outcome" not in r


def test_missing_any_binding_never_match(tmp_path):
    for key in vea.REQUIRED:
        a = _anchor()
        a.pop(key, None)
        r = _run(tmp_path, a)
        assert r["status"] != "MATCH", key
        assert key in r["missing"], key


def test_anchor_inside_archive_is_blocked(tmp_path):
    inside = ROOT / "reports" / "release" / "_tmp_anchor_inside.json"
    inside.write_text(json.dumps(_anchor()), encoding="utf-8")
    try:
        r = vea.verify(inside)
        assert r["status"] == "BLOCKED"
        assert any("ANCHOR_INSIDE_VERIFIED_ARCHIVE" in f for f in r["findings"])
    finally:
        inside.unlink()


def test_anchor_substitution_detected(tmp_path):
    a = _anchor()
    a["release_manifest_sha256"] = "0" * 64
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("release_manifest_sha256" in f for f in r["findings"])


def test_archive_substitution_detected(tmp_path):
    a = _anchor()
    a["source_commit"] = "f" * 40
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("source_commit" in f for f in r["findings"])


def test_publisher_identity_forgery_detected(tmp_path):
    a = _anchor()
    a["publisher"] = "  "
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("EMPTY_PUBLISHER" in f for f in r["findings"])


def test_time_proof_forgery_detected(tmp_path):
    a = _anchor()
    a["published_at"] = "not-a-timestamp"
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("INVALID_PUBLISHED_AT" in f for f in r["findings"])


def test_verification_class_boundary():
    src = (ROOT / "oceanverify" / "signatures" / "verifier.py").read_text(encoding="utf-8")
    assert "MAC_VERIFIED" in src
    assert "SIGNATURE_VERIFIED" in src
