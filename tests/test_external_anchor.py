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


def _has_git_objects() -> bool:
    """True when the published objects are reachable from this checkout."""
    try:
        proc = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, timeout=60)
    except Exception:  # noqa: BLE001 - git may be absent
        return False
    return proc.returncode == 0


# An extracted archive carries no repository history. The bindings are then
# not recomputable, and the cases below are reported as skipped rather than
# as a pass. The behaviour without the objects is checked separately and runs
# in every environment.
HAS_GIT_OBJECTS = _has_git_objects()
requires_git = pytest.mark.skipif(
    not HAS_GIT_OBJECTS,
    reason="the published objects are only reachable in a checkout")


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


@requires_git
def test_positive_match(tmp_path):
    r = _run(tmp_path, _anchor())
    assert r["status"] == "MATCH", r["findings"]
    assert r["engineering_validity"] == "NOT_JUDGED"
    assert r["review_status"] == "NOT_REVIEWED"
    assert "outcome" not in r


@requires_git
def test_missing_any_binding_never_match(tmp_path):
    for key in vea.REQUIRED:
        a = _anchor()
        a.pop(key, None)
        r = _run(tmp_path, a)
        assert r["status"] != "MATCH", key
        assert key in r["missing"], key


@requires_git
def test_anchor_inside_archive_is_blocked(tmp_path):
    inside = ROOT / "reports" / "release" / "_tmp_anchor_inside.json"
    inside.write_text(json.dumps(_anchor()), encoding="utf-8")
    try:
        r = vea.verify(inside)
        assert r["status"] == "BLOCKED"
        assert any("ANCHOR_INSIDE_VERIFIED_ARCHIVE" in f for f in r["findings"])
    finally:
        inside.unlink()


@requires_git
def test_anchor_substitution_detected(tmp_path):
    a = _anchor()
    a["release_manifest_sha256"] = "0" * 64
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("release_manifest_sha256" in f for f in r["findings"])


@requires_git
def test_archive_substitution_detected(tmp_path):
    """A commit this repository does not hold cannot be recomputed."""
    a = _anchor()
    a["source_commit"] = "f" * 40
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("SOURCE_COMMIT_NOT_AVAILABLE" in f for f in r["findings"])


@requires_git
def test_baseline_commit_substitution_detected(tmp_path):
    a = _anchor()
    a["baseline_commit"] = "e" * 40
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("BASELINE_COMMIT_NOT_AVAILABLE" in f for f in r["findings"])


@requires_git
def test_baseline_tree_substitution_detected(tmp_path):
    a = _anchor()
    a["baseline_content_tree_sha256"] = "1" * 64
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("baseline_content_tree_sha256" in f for f in r["findings"])


@requires_git
def test_tree_manifest_substitution_detected(tmp_path):
    a = _anchor()
    a["source_tree_manifest_sha256"] = "2" * 64
    r = _run(tmp_path, a)
    assert r["status"] == "MISMATCH"
    assert any("source_tree_manifest_sha256" in f for f in r["findings"])


@requires_git
def test_publisher_identity_forgery_detected(tmp_path):
    a = _anchor()
    a["publisher"] = "  "
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("EMPTY_PUBLISHER" in f for f in r["findings"])


@requires_git
def test_time_proof_forgery_detected(tmp_path):
    a = _anchor()
    a["published_at"] = "not-a-timestamp"
    r = _run(tmp_path, a)
    assert r["status"] == "INDETERMINATE"
    assert any("INVALID_PUBLISHED_AT" in f for f in r["findings"])


@requires_git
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


def test_without_the_published_objects_the_result_is_indeterminate(tmp_path):
    """Without the published objects nothing can be recomputed.

    This case runs in every environment, including an extracted archive that
    carries no repository history. The result is INDETERMINATE, never a
    match and never a failure dressed up as a pass.
    """
    anchor = {
        "anchor_schema": vea.ANCHOR_SCHEMA,
        "source_repository": "SINOSHOP-OPEN/oceanverify-engine",
        "source_commit": "0" * 40,
        "source_archive_sha256": "0" * 64,
        "source_content_tree_sha256": "0" * 64,
        "baseline_repository": "SINOSHOP-OPEN/oceanverify-engine",
        "baseline_commit": "1" * 40,
        "baseline_content_tree_sha256": "0" * 64,
        "source_tree_manifest_sha256": "0" * 64,
        "release_manifest_sha256": "0" * 64,
        "conformance_payload_sha256": "0" * 64,
        "replay_report_sha256": "0" * 64,
        "tool_integrity_sha256": "0" * 64,
        "publisher": "example-verifier",
        "published_at": "2026-12-21T08:00:00+08:00",
    }
    r = _run(tmp_path, anchor)
    assert r["status"] == "INDETERMINATE"
    assert any("COMMIT_NOT_AVAILABLE" in f for f in r["findings"])
