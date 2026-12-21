"""OVC-08 third-party reproduction tests (synthetic, offline).

No network access, no internal credential, no private content. The published
archive fixture is built at test time from this repository's own files, so the
test exercises the real reproduction path without leaving the machine.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verify"))
import reproduce as rp  # noqa: E402

MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_REL = "standards/verification-tool-manifest.json"


def _sha(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def _canon(rel: str, excluded: tuple[str, ...]) -> str:
    obj = json.loads((ROOT / rel).read_text(encoding="utf-8"))
    return rp.canonical_digest(obj, excluded)


def _build_archive(tmp_path: Path) -> Path:
    """Pack the public tree exactly as a published release archive.

    The whole tracked tree is used, because the public checks run against the
    complete repository. This mirrors what a third party downloads.
    """
    stage = tmp_path / "stage"
    stage.mkdir()
    skip_dirs = {".git", ".pytest_cache", "__pycache__", ".mypy_cache",
                 ".ruff_cache", "build", "dist", ".eggs"}
    for src in sorted(ROOT.rglob("*")):
        rel = src.relative_to(ROOT)
        if any(part in skip_dirs for part in rel.parts):
            continue
        if not src.is_file():
            continue
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(stage, arcname="oceanverify-release")
    return archive


def _anchor_for(archive: Path) -> dict:
    manifest = json.loads((ROOT / MANIFEST_REL).read_text(encoding="utf-8"))
    return {
        "anchor_schema": rp.ANCHOR_SCHEMA,
        "source_repository": manifest["repository"],
        "source_commit": manifest["release_commit"],
        "source_archive_sha256": rp.sha256_file(archive),
        "source_content_tree_sha256": rp.content_tree_digest(archive),
        "release_manifest_sha256": _sha(MANIFEST_REL),
        "conformance_payload_sha256": _canon(PAYLOAD_REL, ("conformance_payload_sha256",)),
        "replay_report_sha256": _canon(REPLAY_REL, ("checked_at",)),
        "tool_integrity_sha256": _canon(TOOL_REL, ("canonical_sha256", "release_commit", "repositories")),
        "publisher": "SINOSHOP-OPEN/independent-verifier",
        "published_at": "2026-12-21T08:00:00+08:00",
    }


def _write_anchor(tmp_path: Path, anchor: dict) -> Path:
    p = tmp_path / "external-anchor.json"
    p.write_text(json.dumps(anchor, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


# --- positive -----------------------------------------------------------------

def test_positive_match(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "MATCH", report["findings"]
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert report["trust_verification_status"] == "NOT_JUDGED"
    assert report["review_status"] == "NOT_REVIEWED"
    assert report["bound"], "no bindings were recorded"


def test_match_binds_every_required_field(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    for key in ("source_repository", "source_commit", "release_manifest_sha256",
                "conformance_payload_sha256", "replay_report_sha256",
                "tool_integrity_sha256"):
        assert key in report["bound"], key
        assert report["bound"][key]["bound"] is True, key


# --- negative: archive substitution -------------------------------------------

def test_archive_trailing_garbage_is_reported_but_content_survives(tmp_path):
    """Trailing bytes appended to a gzip archive do not change its content.

    The gzip format ignores trailing garbage, so the extracted content is
    identical. The reproduction therefore still concludes MATCH on the content
    binding, but it must report the byte difference instead of hiding it.
    """
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    other = tmp_path / "other.tar.gz"
    shutil.copy2(archive, other)
    with other.open("ab") as fh:
        fh.write(b"\x00tamper")
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=other)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["archive_bytes"] is False
    assert "ARCHIVE_BYTES_DIFFER" in report["findings"]
    assert report["checks"]["content_tree_digest"] is True


def test_content_substitution_is_mismatch(tmp_path):
    """A different file content is caught even when the bytes differ too."""
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    stage = tmp_path / "stage2"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    (stage / "README.md").write_text("altered content\n", encoding="utf-8")
    other = tmp_path / "altered.tar.gz"
    with tarfile.open(other, "w:gz") as tf:
        tf.add(stage, arcname="oceanverify-release")
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=other)
    assert report["status"] == "MISMATCH"
    assert "CONTENT_TREE_MISMATCH" in report["findings"]


def test_same_content_different_compression_still_matches(tmp_path):
    """The content binding survives a different compression variant.

    A verifier who downloads from a different endpoint gets different
    compressed bytes but identical content. The reproduction must still
    conclude MATCH, and must report the byte difference without failing.
    """
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    recompressed = tmp_path / "recompressed.tar.gz"
    with tarfile.open(archive, "r:gz") as src, \
            tarfile.open(recompressed, "w:gz", compresslevel=9) as dst:
        for member in src.getmembers():
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
    assert rp.sha256_file(archive) != rp.sha256_file(recompressed), \
        "the fixture must actually produce different compressed bytes"
    assert rp.content_tree_digest(archive) == rp.content_tree_digest(recompressed)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=recompressed)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["archive_bytes"] is False
    assert report["checks"]["content_tree_digest"] is True


# --- negative: anchor substitution --------------------------------------------

def test_anchor_substitution_is_mismatch(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["conformance_payload_sha256"] = "0" * 64
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "MISMATCH"
    assert any(f.startswith("BINDING_MISMATCH") for f in report["findings"])


def test_commit_substitution_is_mismatch(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["source_commit"] = "b" * 40
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "MISMATCH"


def test_publisher_forgery_does_not_grant_match(tmp_path):
    """A forged publisher label must not make a wrong anchor match."""
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["publisher"] = "totally-trusted-verifier"
    anchor["release_manifest_sha256"] = "1" * 64
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "MISMATCH"


def test_time_proof_forgery_does_not_grant_match(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["published_at"] = "2999-01-01T00:00:00+08:00"
    anchor["tool_integrity_sha256"] = "2" * 64
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "MISMATCH"


# --- negative: incomplete anchor ----------------------------------------------

def test_missing_binding_is_indeterminate(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    del anchor["publisher"]
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "INDETERMINATE"
    assert any(f.startswith("MISSING_BINDINGS") for f in report["findings"])


def test_short_commit_is_indeterminate(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["source_commit"] = "abc1234"
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "INDETERMINATE"
    assert "INVALID_SOURCE_COMMIT" in report["findings"]


def test_invalid_published_at_is_indeterminate(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["published_at"] = "not-a-time"
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "INDETERMINATE"
    assert "INVALID_PUBLISHED_AT" in report["findings"]


def test_empty_publisher_is_indeterminate(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    anchor["publisher"] = "   "
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["status"] == "INDETERMINATE"
    assert "EMPTY_PUBLISHER" in report["findings"]


# --- negative: unavailable sources --------------------------------------------

def test_missing_anchor_file_is_indeterminate(tmp_path):
    report = rp.reproduce(tmp_path / "nope.json")
    assert report["status"] == "INDETERMINATE"
    assert "ANCHOR_FILE_UNAVAILABLE" in report["findings"]


def test_unparseable_anchor_is_indeterminate(tmp_path):
    p = tmp_path / "broken.json"
    p.write_text("{not json", encoding="utf-8")
    report = rp.reproduce(p)
    assert report["status"] == "INDETERMINATE"
    assert any(f.startswith("ANCHOR_UNPARSEABLE") for f in report["findings"])


def test_missing_archive_file_is_indeterminate(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    report = rp.reproduce(_write_anchor(tmp_path, anchor),
                          archive_path=tmp_path / "absent.tar.gz")
    assert report["status"] == "INDETERMINATE"
    assert "ARCHIVE_FILE_UNAVAILABLE" in report["findings"]


# --- boundary -----------------------------------------------------------------

def test_report_never_claims_engineering_validity(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive)
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert "PASS" not in json.dumps(report)
    assert report["status"] in ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")


def test_archive_without_evidence_records_is_mismatch(tmp_path):
    """An archive that differs in content is a MISMATCH, even with a baseline.

    The baseline supplies the published evidence records; it never excuses a
    content difference in the archive itself. Stripping the records changes
    the archive content, so the content tree binding must fail.
    """
    archive = _build_archive(tmp_path)
    stage = tmp_path / "stage_bare"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    for rel in (MANIFEST_REL, PAYLOAD_REL, REPLAY_REL, TOOL_REL):
        p = stage / rel
        if p.exists():
            p.unlink()
    bare = tmp_path / "bare.tar.gz"
    with tarfile.open(bare, "w:gz") as tf:
        tf.add(stage, arcname="oceanverify-release")

    anchor = _anchor_for(archive)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=bare,
                          baseline=ROOT)
    assert report["status"] == "MISMATCH"
    assert "CONTENT_TREE_MISMATCH" in report["findings"]


def test_baseline_supplies_the_evidence_records(tmp_path):
    """The evidence digests come from the baseline, not from the archive.

    The archive is kept intact, but its evidence records are ignored: the
    baseline tree is what the digests are recomputed from.
    """
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    for rel in (MANIFEST_REL, PAYLOAD_REL, REPLAY_REL, TOOL_REL):
        src = ROOT / rel
        dst = baseline / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive,
                          baseline=baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["bound"]["release_manifest_sha256"]["bound"] is True
    assert report["bound"]["tool_integrity_sha256"]["bound"] is True


def test_missing_baseline_evidence_is_indeterminate(tmp_path):
    archive = _build_archive(tmp_path)
    anchor = _anchor_for(archive)
    empty = tmp_path / "empty_baseline"
    empty.mkdir()
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive,
                          baseline=empty)
    assert report["status"] == "INDETERMINATE"
    assert "BASELINE_EVIDENCE_UNAVAILABLE" in report["findings"]
