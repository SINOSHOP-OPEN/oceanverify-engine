"""OVC-08 third-party reproduction tests (synthetic, offline).

No network access, no internal credential, no private content. The published
archive fixture is built at test time from this repository's own files, so the
test exercises the real reproduction path without leaving the machine.

Two independent sources are built for every fixture:

  Source A - the source archive, packed from the repository tree;
  Source B - the evidence baseline archive, holding the published records and
             the per-file tree manifest, pinned to a second commit.

Every negative case states which binding caught the difference, so a test
failure names the mechanism instead of only the outcome.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verify"))
import reproduce as rp  # noqa: E402

MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_REL = "standards/verification-tool-manifest.json"
TREE_MANIFEST_REL = "reports/release/source-tree-manifest.json"

SKIP_DIRS = {".git", ".pytest_cache", "__pycache__", ".mypy_cache",
             ".ruff_cache", "build", "dist", ".eggs"}


def _sha(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def _canon(rel: str, excluded: tuple[str, ...]) -> str:
    obj = json.loads((ROOT / rel).read_text(encoding="utf-8"))
    return rp.canonical_digest(obj, excluded)


def _stage_repo(tmp_path: Path) -> Path:
    """Copy the public tree into a staging directory.

    The whole tracked tree is used, because the public checks run against the
    complete repository. The published tree manifest is excluded: it
    describes this tree, so it cannot be part of the tree it describes.
    """
    stage = tmp_path / "stage"
    stage.mkdir()
    for src in sorted(ROOT.rglob("*")):
        rel = src.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if not src.is_file():
            continue
        if rel.as_posix() == TREE_MANIFEST_REL:
            continue
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return stage


def _tar_dir(stage: Path, out: Path, arcname: str) -> Path:
    with tarfile.open(out, "w:gz") as tf:
        tf.add(stage, arcname=arcname)
    return out


def _tar_entries(out: Path, entries: list, arcname: str = "oceanverify-release") -> Path:
    """Build a tar archive from explicit (name, payload) entries."""
    with tarfile.open(out, "w:gz") as tf:
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(payload))
    return out


def _fixtures(tmp_path: Path):
    """Build the source archive, the baseline archive and the anchor."""
    stage = _stage_repo(tmp_path)
    source_archive = _tar_dir(stage, tmp_path / "release.tar.gz", "oceanverify-release")

    source_files, _root = rp.collect_content_tree(source_archive)
    release = json.loads((ROOT / MANIFEST_REL).read_text(encoding="utf-8"))
    manifest = rp.build_tree_manifest(release["repository"], release["release_commit"],
                                      source_files)

    baseline_stage = tmp_path / "baseline_stage"
    shutil.copytree(stage, baseline_stage)
    manifest_path = baseline_stage / TREE_MANIFEST_REL
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, sort_keys=True,
                                 indent=2) + "\n").encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    baseline_archive = _tar_dir(baseline_stage, tmp_path / "baseline.tar.gz",
                                 "oceanverify-baseline")

    baseline_files, _ = rp.collect_content_tree(baseline_archive)
    anchor = {
        "anchor_schema": rp.ANCHOR_SCHEMA,
        "source_repository": release["repository"],
        "source_commit": release["release_commit"],
        "source_archive_sha256": rp.sha256_file(source_archive),
        "source_content_tree_sha256": rp.tree_digest_from_files(source_files),
        "baseline_repository": release["repository"],
        "baseline_commit": "b" * 40,
        "baseline_content_tree_sha256": rp.tree_digest_from_files(baseline_files),
        "source_tree_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "release_manifest_sha256": _sha(MANIFEST_REL),
        "conformance_payload_sha256": _canon(PAYLOAD_REL, ("conformance_payload_sha256",)),
        "replay_report_sha256": _canon(REPLAY_REL, ("checked_at",)),
        "tool_integrity_sha256": _canon(TOOL_REL, ("canonical_sha256", "release_commit",
                                                   "repositories")),
        "publisher": "SINOSHOP-OPEN/independent-verifier",
        "published_at": "2026-12-21T08:00:00+08:00",
    }
    return source_archive, baseline_archive, anchor


def _write_anchor(tmp_path: Path, anchor: dict) -> Path:
    p = tmp_path / "external-anchor.json"
    p.write_text(json.dumps(anchor, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def _run(tmp_path, anchor, archive, baseline_archive):
    return rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=archive,
                         baseline_archive=baseline_archive)


# --- positive -----------------------------------------------------------------

def test_positive_match(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert report["trust_verification_status"] == "NOT_JUDGED"
    assert report["publisher_trust"] == "NOT_JUDGED"
    assert report["review_status"] == "NOT_REVIEWED"
    assert report["bound"], "no bindings were recorded"


def test_match_binds_every_required_field(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    report = _run(tmp_path, anchor, source, baseline)
    for key in ("source_repository", "source_commit", "source_content_tree_sha256",
                "baseline_content_tree_sha256", "source_tree_manifest_sha256",
                "release_manifest_sha256", "conformance_payload_sha256",
                "replay_report_sha256", "tool_integrity_sha256"):
        assert key in report["bound"], key
        assert report["bound"][key]["bound"] is True, key


def test_both_sources_are_confirmed(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    report = _run(tmp_path, anchor, source, baseline)
    assert report["checks"]["baseline_independently_confirmed"] is True
    assert report["checks"]["baseline_mode"] == "archive"
    assert report["checks"]["content_tree_digest"] is True
    assert report["checks"]["baseline_content_tree_digest"] is True


# --- negative: archive substitution -------------------------------------------

def test_archive_trailing_garbage_is_reported_but_content_survives(tmp_path):
    """Trailing bytes appended to a gzip archive do not change its content.

    The gzip format ignores trailing garbage, so the extracted content is
    identical. The reproduction therefore still concludes MATCH on the content
    binding, but it must report the byte difference instead of hiding it.
    """
    source, baseline, anchor = _fixtures(tmp_path)
    other = tmp_path / "other.tar.gz"
    shutil.copy2(source, other)
    with other.open("ab") as fh:
        fh.write(b"\x00tamper")
    report = _run(tmp_path, anchor, other, baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["archive_bytes"] is False
    assert "ARCHIVE_BYTES_DIFFER" in report["findings"]
    assert report["checks"]["content_tree_digest"] is True


def test_content_substitution_is_mismatch_and_located(tmp_path):
    """A changed file content is caught and the file is named."""
    source, baseline, anchor = _fixtures(tmp_path)
    stage = tmp_path / "stage2"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    (stage / "README.md").write_text("altered content\n", encoding="utf-8")
    other = _tar_dir(stage, tmp_path / "altered.tar.gz", "oceanverify-release")
    report = _run(tmp_path, anchor, other, baseline)
    assert report["status"] == "MISMATCH"
    assert "SOURCE_TREE_DIFFERS_FROM_MANIFEST" in report["findings"]
    assert "README.md" in report["tree_diff"]["changed"]


def test_added_file_is_mismatch_and_located(tmp_path):
    """An added file changes the tree and is located."""
    source, baseline, anchor = _fixtures(tmp_path)
    stage = tmp_path / "stage2"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    (stage / "injected.md").write_text("extra\n", encoding="utf-8")
    other = _tar_dir(stage, tmp_path / "added.tar.gz", "oceanverify-release")
    report = _run(tmp_path, anchor, other, baseline)
    assert report["status"] == "MISMATCH"
    assert "injected.md" in report["tree_diff"]["added"]


def test_removed_file_is_mismatch_and_located(tmp_path):
    """A removed file changes the tree and is located."""
    source, baseline, anchor = _fixtures(tmp_path)
    stage = tmp_path / "stage2"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    (stage / "README.md").unlink()
    other = _tar_dir(stage, tmp_path / "removed.tar.gz", "oceanverify-release")
    report = _run(tmp_path, anchor, other, baseline)
    assert report["status"] == "MISMATCH"
    assert "README.md" in report["tree_diff"]["removed"]


def test_path_substitution_is_mismatch_and_located(tmp_path):
    """A renamed file is reported as one removal and one addition."""
    source, baseline, anchor = _fixtures(tmp_path)
    stage = tmp_path / "stage2"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    (stage / "README.md").rename(stage / "README-RENAMED.md")
    other = _tar_dir(stage, tmp_path / "renamed.tar.gz", "oceanverify-release")
    report = _run(tmp_path, anchor, other, baseline)
    assert report["status"] == "MISMATCH"
    assert "README.md" in report["tree_diff"]["removed"]
    assert "README-RENAMED.md" in report["tree_diff"]["added"]


def test_member_order_does_not_change_the_content_tree(tmp_path):
    """The content tree is a set, so a different member order still matches."""
    source, baseline, anchor = _fixtures(tmp_path)
    reordered = tmp_path / "reordered.tar.gz"
    with tarfile.open(source, "r:gz") as src, \
            tarfile.open(reordered, "w:gz") as dst:
        for member in reversed(src.getmembers()):
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
    assert rp.sha256_file(source) != rp.sha256_file(reordered), \
        "the fixture must actually produce different archive bytes"
    report = _run(tmp_path, anchor, reordered, baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["archive_bytes"] is False
    assert report["checks"]["content_tree_digest"] is True


def test_same_content_different_compression_still_matches(tmp_path):
    """The content binding survives a different compression variant."""
    source, baseline, anchor = _fixtures(tmp_path)
    recompressed = tmp_path / "recompressed.tar.gz"
    with tarfile.open(source, "r:gz") as src, \
            tarfile.open(recompressed, "w:gz", compresslevel=9) as dst:
        for member in src.getmembers():
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
    assert rp.sha256_file(source) != rp.sha256_file(recompressed), \
        "the fixture must actually produce different compressed bytes"
    assert rp.content_tree_digest(source) == rp.content_tree_digest(recompressed)
    report = _run(tmp_path, anchor, recompressed, baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["archive_bytes"] is False
    assert report["checks"]["content_tree_digest"] is True


def test_different_archive_root_name_still_matches(tmp_path):
    """The endpoint-specific root name is stripped and never enters the digest.

    Two download endpoints name the archive root differently for the same
    commit. The content tree must be identical, otherwise a verifier on one
    endpoint could never reproduce a release published from the other.
    """
    source, baseline, anchor = _fixtures(tmp_path)
    entries = []
    with tarfile.open(source, "r:gz") as src:
        for member in src.getmembers():
            if not member.isfile():
                continue
            payload = src.extractfile(member).read()
            name = member.name.split("/", 1)[1] if "/" in member.name else member.name
            entries.append(("OTHER-ROOT-" + "f" * 7 + "/" + name, payload))
    other = _tar_entries(tmp_path / "otherroot.tar.gz", entries)
    assert rp.content_tree_digest(source) == rp.content_tree_digest(other)
    report = _run(tmp_path, anchor, other, baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["content_tree_digest"] is True


def test_archive_without_a_root_directory_is_accepted(tmp_path):
    """An archive that is a tree in itself is extracted and reproduced.

    A local archive may carry no single top-level directory. The tree root is
    then the extraction directory itself, and the content tree digest is the
    same as the one of the rooted variant.
    """
    source, baseline, anchor = _fixtures(tmp_path)
    rootless_baseline = tmp_path / "baseline_rootless.tar.gz"
    with tarfile.open(baseline, "r:gz") as src, \
            tarfile.open(rootless_baseline, "w:gz") as dst:
        for member in src.getmembers():
            if not member.isfile():
                continue
            name = member.name.split("/", 1)[1] if "/" in member.name else member.name
            info = tarfile.TarInfo(name)
            info.size = member.size
            info.mtime = 0
            dst.addfile(info, src.extractfile(member))
    assert rp.content_tree_digest(baseline) == rp.content_tree_digest(rootless_baseline)
    report = _run(tmp_path, anchor, source, rootless_baseline)
    assert report["status"] == "MATCH", report["findings"]
    assert report["checks"]["baseline_content_tree_digest"] is True


# --- negative: content tree rules ---------------------------------------------

def test_duplicate_path_is_indeterminate(tmp_path):
    """Two members with the same path make the tree ambiguous."""
    archive = _tar_entries(tmp_path / "dup.tar.gz",
                           [("root/a.txt", b"one"), ("root/a.txt", b"two")])
    with pytest.raises(rp.ContentTreeError) as excinfo:
        rp.collect_content_tree(archive)
    assert excinfo.value.code == "CONTENT_TREE_DUPLICATE_PATH"


def test_unicode_normalization_conflict_is_indeterminate(tmp_path):
    """Two spellings of the same name make the tree ambiguous."""
    name_nfc = unicodedata.normalize("NFC", "café.txt")
    name_nfd = unicodedata.normalize("NFD", "café.txt")
    assert name_nfc != name_nfd
    archive = _tar_entries(tmp_path / "nfc.tar.gz",
                           [("root/" + name_nfc, b"one"), ("root/" + name_nfd, b"two")])
    with pytest.raises(rp.ContentTreeError) as excinfo:
        rp.collect_content_tree(archive)
    assert excinfo.value.code == "CONTENT_TREE_NORMALIZATION_CONFLICT"


def test_symlink_member_is_rejected(tmp_path):
    """A symbolic link has no published content semantics and is refused."""
    archive = tmp_path / "link.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("root/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "target.txt"
        tf.addfile(info)
    with pytest.raises(rp.ContentTreeError) as excinfo:
        rp.collect_content_tree(archive)
    assert excinfo.value.code == "CONTENT_TREE_SYMLINK_REJECTED"


def test_path_traversal_is_rejected(tmp_path):
    """A member that escapes the archive root is refused."""
    archive = _tar_entries(tmp_path / "traversal.tar.gz",
                           [("root/../../escape.txt", b"x")])
    with pytest.raises(rp.ContentTreeError) as excinfo:
        rp.collect_content_tree(archive)
    assert excinfo.value.code == "CONTENT_TREE_PATH_TRAVERSAL"


def test_absolute_path_is_rejected(tmp_path):
    """An absolute member path is refused."""
    archive = _tar_entries(tmp_path / "absolute.tar.gz",
                           [("/etc/passwd", b"x")])
    with pytest.raises(rp.ContentTreeError) as excinfo:
        rp.collect_content_tree(archive)
    assert excinfo.value.code == "CONTENT_TREE_ABSOLUTE_PATH"


# --- negative: anchor substitution --------------------------------------------

def test_anchor_substitution_is_mismatch(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["conformance_payload_sha256"] = "0" * 64
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MISMATCH"
    assert any(f.startswith("BINDING_MISMATCH") for f in report["findings"])


def test_commit_substitution_is_mismatch(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["source_commit"] = "b" * 40
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MISMATCH"


def test_publisher_forgery_does_not_grant_match(tmp_path):
    """A forged publisher label must not make a wrong anchor match."""
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["publisher"] = "totally-trusted-verifier"
    anchor["release_manifest_sha256"] = "1" * 64
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MISMATCH"


def test_time_proof_forgery_does_not_grant_match(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["published_at"] = "2999-01-01T00:00:00+08:00"
    anchor["tool_integrity_sha256"] = "2" * 64
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MISMATCH"


def test_tree_manifest_digest_substitution_is_mismatch(tmp_path):
    """The per-file manifest is bound, so it cannot be swapped silently."""
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["source_tree_manifest_sha256"] = "3" * 64
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MISMATCH"
    assert "TREE_MANIFEST_DIGEST_MISMATCH" in report["findings"]


# --- negative: incomplete anchor ----------------------------------------------

def test_missing_binding_is_indeterminate(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    del anchor["publisher"]
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "INDETERMINATE"
    assert any(f.startswith("MISSING_BINDINGS") for f in report["findings"])


def test_missing_baseline_binding_is_indeterminate(tmp_path):
    """Without a pinned baseline commit the anchor cannot be a statement."""
    source, baseline, anchor = _fixtures(tmp_path)
    del anchor["baseline_commit"]
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "INDETERMINATE"
    assert "baseline_commit" in " ".join(report["findings"])


def test_short_commit_is_indeterminate(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["source_commit"] = "abc1234"
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "INDETERMINATE"
    assert "INVALID_COMMIT:source_commit" in report["findings"]


def test_short_baseline_commit_is_indeterminate(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["baseline_commit"] = "abc1234"
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "INDETERMINATE"
    assert "INVALID_COMMIT:baseline_commit" in report["findings"]


def test_invalid_published_at_is_indeterminate(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["published_at"] = "not-a-time"
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "INDETERMINATE"
    assert "INVALID_PUBLISHED_AT" in report["findings"]


def test_empty_publisher_is_indeterminate(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["publisher"] = "   "
    report = _run(tmp_path, anchor, source, baseline)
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
    source, baseline, anchor = _fixtures(tmp_path)
    report = _run(tmp_path, anchor, tmp_path / "absent.tar.gz", baseline)
    assert report["status"] == "INDETERMINATE"
    assert "ARCHIVE_FILE_UNAVAILABLE" in report["findings"]


def test_missing_baseline_archive_is_indeterminate(tmp_path):
    """A baseline that cannot be obtained is never replaced silently."""
    source, baseline, anchor = _fixtures(tmp_path)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=source,
                          baseline_archive=tmp_path / "absent.tar.gz")
    assert report["status"] == "INDETERMINATE"
    assert "BASELINE_ARCHIVE_UNAVAILABLE" in report["findings"]


def test_baseline_content_tree_substitution_is_mismatch(tmp_path):
    """A baseline that is not the pinned tree is a mismatch, not a pass."""
    source, baseline, anchor = _fixtures(tmp_path)
    anchor["baseline_content_tree_sha256"] = "4" * 64
    report = _run(tmp_path, anchor, source, baseline)
    assert report["status"] == "MISMATCH"
    assert "BASELINE_CONTENT_TREE_MISMATCH" in report["findings"]


def test_baseline_directory_without_commit_is_indeterminate(tmp_path):
    """A baseline directory that cannot be tied to a commit is not confirmed."""
    source, baseline, anchor = _fixtures(tmp_path)
    plain = tmp_path / "plain_baseline"
    plain.mkdir()
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=source,
                          baseline_dir=plain)
    assert report["status"] == "INDETERMINATE"
    assert "BASELINE_COMMIT_UNCONFIRMED" in report["findings"]


# --- boundary -----------------------------------------------------------------

def test_report_never_claims_engineering_validity(tmp_path):
    source, baseline, anchor = _fixtures(tmp_path)
    report = _run(tmp_path, anchor, source, baseline)
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert "PASS" not in json.dumps(report)
    assert report["status"] in ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")


def test_archive_without_evidence_records_is_mismatch(tmp_path):
    """An archive that differs in content is a MISMATCH, even with a baseline.

    The baseline supplies the published evidence records; it never excuses a
    content difference in the archive itself.
    """
    source, baseline, anchor = _fixtures(tmp_path)
    stage = tmp_path / "stage_bare"
    shutil.copytree(tmp_path / "stage", stage, dirs_exist_ok=True)
    for rel in (MANIFEST_REL, PAYLOAD_REL, REPLAY_REL, TOOL_REL):
        p = stage / rel
        if p.exists():
            p.unlink()
    bare = _tar_dir(stage, tmp_path / "bare.tar.gz", "oceanverify-release")
    report = _run(tmp_path, anchor, bare, baseline)
    assert report["status"] == "MISMATCH"
    assert "SOURCE_TREE_DIFFERS_FROM_MANIFEST" in report["findings"]


def test_baseline_supplies_the_evidence_records(tmp_path):
    """The evidence digests come from the baseline, not from the archive."""
    source, baseline, anchor = _fixtures(tmp_path)
    report = _run(tmp_path, anchor, source, baseline)
    assert report["bound"]["release_manifest_sha256"]["bound"] is True
    assert report["bound"]["tool_integrity_sha256"]["bound"] is True


def test_missing_baseline_evidence_is_indeterminate(tmp_path):
    """A baseline without the published records cannot conclude anything."""
    source, baseline, anchor = _fixtures(tmp_path)
    empty = tmp_path / "empty_baseline"
    empty.mkdir()
    with tarfile.open(empty / "baseline.tar.gz", "w:gz") as tf:
        info = tarfile.TarInfo("root/placeholder.txt")
        payload = b"placeholder\n"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=source,
                          baseline_archive=empty / "baseline.tar.gz")
    assert report["status"] == "INDETERMINATE"
    assert "TREE_MANIFEST_UNAVAILABLE" in report["findings"]


def _git_commit_in(directory: Path) -> str:
    """Make the directory a git checkout and return the commit it is at."""
    env = dict(os.environ)
    env.update({"GIT_AUTHOR_NAME": "reproduce-test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "reproduce-test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid"})
    for args in (["init"], ["add", "-A"],
                 ["commit", "-m", "baseline checkout"]):
        proc = subprocess.run(["git", "-C", str(directory)] + args,
                              capture_output=True, env=env, timeout=120)
        assert proc.returncode == 0, (args, proc.stderr[-400:])
    proc = subprocess.run(["git", "-C", str(directory), "rev-parse", "HEAD"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0
    return proc.stdout.strip()


def test_baseline_directory_mode_reports_the_tree_without_enforcing_it(tmp_path):
    """The directory mode reports the baseline tree; it does not enforce it.

    A working tree carries residue and platform-dependent line endings, so its
    content tree cannot equal the tree of the published baseline archive. The
    mode enforces the commit the tree is checked out at instead. The final
    binding comparison used to enforce the reported tree as well, so every run
    of this mode ended in a mismatch the mode never promised to test.
    """
    source, _baseline_archive, anchor = _fixtures(tmp_path)
    stage = tmp_path / "baseline_stage"
    checkout = tmp_path / "baseline_checkout"
    shutil.copytree(stage, checkout)
    anchor["baseline_commit"] = _git_commit_in(checkout)
    report = rp.reproduce(_write_anchor(tmp_path, anchor), archive_path=source,
                          baseline_dir=checkout)
    assert report["status"] == "MATCH", report["findings"]
    entry = report["bound"]["baseline_content_tree_sha256"]
    assert entry["bound"] is None
    assert entry["enforced"] is False
    assert "BASELINE_CONTENT_TREE_REPORTED_NOT_ENFORCED" in report["findings"]
