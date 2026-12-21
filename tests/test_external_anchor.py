"""OVC-07/OVC-08 external anchor binding negative tests (synthetic).

The anchor fixture is built at test time from the repository's own git
objects, then written OUTSIDE the tree to represent a verifier-supplied
external anchor. The expected digests are recomputed in the test with a path
that is independent of the tool under test, so a matching anchor really means
that the two agree on the published objects.

No private content. No dependence on files outside this repository.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "verify"))
import release_git  # noqa: E402
import verify_external_anchor as vea  # noqa: E402
import reproduce as rp  # noqa: E402

MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_REL = "standards/verification-tool-manifest.json"
TREE_MANIFEST_REL = "reports/release/source-tree-manifest.json"


def _git(args) -> bytes:
    proc = subprocess.run(["git", "-C", str(ROOT)] + list(args),
                          capture_output=True, timeout=120)
    assert proc.returncode == 0, args
    return proc.stdout


def _tree_digest(commit: str) -> str:
    """The content tree digest of a commit, computed independently."""
    blob = _git(["archive", "--format=tar", commit])
    handle = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
    handle.write(blob)
    handle.close()
    try:
        files, _root = rp.collect_content_tree(Path(handle.name))
    finally:
        Path(handle.name).unlink(missing_ok=True)
    return rp.tree_digest_from_files(files)


def _file_digest(commit: str, rel: str) -> str:
    return hashlib.sha256(_git(["show", commit + ":" + rel])).hexdigest()


def _canon_at(commit: str, rel: str, excluded) -> str:
    obj = json.loads(_git(["show", commit + ":" + rel]).decode("utf-8"))
    return rp.canonical_digest(obj, excluded)


def _commits() -> tuple:
    source = json.loads((ROOT / MANIFEST_REL).read_text(encoding="utf-8"))["release_commit"]
    baseline = _git(["rev-parse", "HEAD"]).decode("utf-8").strip()
    return source, baseline


def _anchor() -> dict:
    source_commit, baseline_commit = _commits()
    release = json.loads((ROOT / MANIFEST_REL).read_text(encoding="utf-8"))
    return {
        "anchor_schema": vea.ANCHOR_SCHEMA,
        "source_repository": release["repository"],
        "source_commit": source_commit,
        "source_archive_sha256": release["archive_sha256"],
        "source_content_tree_sha256": _tree_digest(source_commit),
        "baseline_repository": release["repository"],
        "baseline_commit": baseline_commit,
        "baseline_content_tree_sha256": _tree_digest(baseline_commit),
        "source_tree_manifest_sha256": _file_digest(baseline_commit, TREE_MANIFEST_REL),
        "release_manifest_sha256": _file_digest(baseline_commit, MANIFEST_REL),
        "conformance_payload_sha256": _canon_at(baseline_commit, PAYLOAD_REL,
                                                ("conformance_payload_sha256",)),
        "replay_report_sha256": _canon_at(baseline_commit, REPLAY_REL, ("checked_at",)),
        "tool_integrity_sha256": _canon_at(baseline_commit, TOOL_REL,
                                           ("canonical_sha256", "release_commit",
                                            "repositories")),
        "publisher": "SINOSHOP-OPEN/independent-verifier",
        "published_at": "2026-12-21T08:00:00+08:00",
    }


def _run(tmp_path: Path, anchor: dict) -> dict:
    p = tmp_path / "external-anchor.json"
    p.write_text(json.dumps(anchor, ensure_ascii=False), encoding="utf-8")
    return vea.verify(p)


def test_positive_match(tmp_path):
    r = _run(tmp_path, _anchor())
    assert r["status"] == "MATCH", r["findings"]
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
    """A commit this repository does not hold cannot be recomputed."""
    a = _anchor()
    a["source_commit"] = "f" * 40
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("SOURCE_COMMIT_NOT_AVAILABLE" in f for f in r["findings"])


def test_baseline_commit_substitution_detected(tmp_path):
    a = _anchor()
    a["baseline_commit"] = "e" * 40
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("BASELINE_COMMIT_NOT_AVAILABLE" in f for f in r["findings"])


def test_baseline_tree_substitution_detected(tmp_path):
    a = _anchor()
    a["baseline_content_tree_sha256"] = "1" * 64
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("baseline_content_tree_sha256" in f for f in r["findings"])


def test_tree_manifest_substitution_detected(tmp_path):
    a = _anchor()
    a["source_tree_manifest_sha256"] = "2" * 64
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("source_tree_manifest_sha256" in f for f in r["findings"])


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


def test_short_baseline_commit_detected(tmp_path):
    a = _anchor()
    a["baseline_commit"] = "abc1234"
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("INVALID_COMMIT:baseline_commit" in f for f in r["findings"])


def test_verification_class_boundary():
    src = (ROOT / "oceanverify" / "signatures" / "verifier.py").read_text(encoding="utf-8")
    assert "MAC_VERIFIED" in src
    assert "SIGNATURE_VERIFIED" in src
