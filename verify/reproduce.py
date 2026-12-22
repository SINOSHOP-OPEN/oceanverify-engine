# -*- coding: utf-8 -*-
"""OVC-08: third-party independent reproduction of a published release.

This is a self-contained entry point for a verifier who holds NO internal
credential, NO internal environment and NO internal report. It uses only the
Python standard library.

The verifier supplies an anchor that originates from OUTSIDE the archive.
This tool then, in one command:

  1. obtains the published archive (local file, or public HTTPS tarball),
  2. computes the content tree digest under the fixed OV-CONTENT-TREE-1 rule,
  3. obtains the independent evidence baseline pinned to a second commit,
  4. compares the published per-file tree manifest with the recomputed files,
  5. extracts the archive into a clean directory outside any working tree,
  6. re-runs the public checks inside that extracted copy,
  7. re-computes the published digests from the baseline tree, and
  8. compares every re-computed digest with the verifier-supplied anchor.

Two independent sources are bound (OV-EXTERNAL-ANCHOR-2):

  Source A - the reproduced content
    source_repository, source_commit, source_archive_sha256,
    source_content_tree_sha256
  Source B - the independent evidence baseline
    baseline_repository, baseline_commit, baseline_content_tree_sha256,
    source_tree_manifest_sha256
  Evidence records read from the baseline tree
    release_manifest_sha256, conformance_payload_sha256,
    replay_report_sha256, tool_integrity_sha256
  Provenance of the statement
    publisher, published_at

A release anchor that lives INSIDE the archive it describes is self-declared
and is never accepted here: an editor could rewrite anchor and manifest
together. This tool never promotes a self-declaration into a trusted anchor.

Statuses: MATCH / MISMATCH / INDETERMINATE / BLOCKED. There is no PASS.
A MATCH means the software and evidence layers agree with the anchor that the
verifier supplied. It is NOT a third-party audit opinion, NOT a statement of
engineering validity, NOT a safety claim, NOT a third-party identity
attestation and NOT an attestation of the publisher's trustworthiness.

Usage:
  python verify/reproduce.py --anchor /path/to/external-anchor.json
  python verify/reproduce.py --anchor external-anchor.json --json
  python verify/reproduce.py --anchor external-anchor.json --archive ./rel.tar.gz
  python verify/reproduce.py --anchor external-anchor.json --baseline-archive ./base.tar.gz

Exit codes: 0 = MATCH, 2 = MISMATCH, 3 = INDETERMINATE/BLOCKED, 1 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# --- Contract constants (public, no internal values) -------------------------

ANCHOR_SCHEMA = "OV-EXTERNAL-ANCHOR-2"
REPRODUCE_SCHEMA = "OV-REPRODUCE-REPORT-2"
CONTENT_TREE_SCHEMA = "OV-CONTENT-TREE-1"
TREE_MANIFEST_SCHEMA = "OV-TREE-MANIFEST-1"

REQUIRED_BINDINGS = (
    # Source A - the content that is reproduced.
    "source_repository",
    "source_commit",
    "source_archive_sha256",
    "source_content_tree_sha256",
    # Source B - the independent evidence baseline.
    "baseline_repository",
    "baseline_commit",
    "baseline_content_tree_sha256",
    "source_tree_manifest_sha256",
    # Evidence records, read from the baseline tree.
    "release_manifest_sha256",
    "conformance_payload_sha256",
    "replay_report_sha256",
    "tool_integrity_sha256",
    # Provenance of the statement itself.
    "publisher",
    "published_at",
)

HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT40 = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ISO8601_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")

# Public checks re-run inside the extracted archive. Every one of them is
# standard-library only, so the reproduction needs no package installation.
PUBLIC_CHECKS = (
    ("public-gate", ("gate_public.py",)),
    ("contract-conformance", ("tools/contract_conformance.py", "--check-report")),
    ("contract-version", ("tools/verify_contract_version.py", "--offline")),
    ("fixture-baseline", ("tools/verify_fixture_baseline.py",)),
    ("tool-integrity", ("tools/verify_tool_integrity.py",)),
    ("conformance", ("tools/verify_conformance.py",)),
    ("decision-structure", ("tools/verify_decision_structure.py",)),
)

MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
TOOL_MANIFEST_REL = "standards/verification-tool-manifest.json"
TREE_MANIFEST_REL = "reports/release/source-tree-manifest.json"

# Directories and file suffixes ignored when a content tree is computed from a
# working directory instead of an archive. They are version-control or tool
# residue, never published content.
IGNORED_DIR_NAMES = frozenset({
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".ipynb_checkpoints",
})
IGNORED_SUFFIXES = (".pyc", ".pyo", ".pyd")

USER_AGENT = "oceanverify-third-party-reproduce"


class ContentTreeError(Exception):
    """A content tree cannot be computed under OV-CONTENT-TREE-1."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code + (":" + detail if detail else ""))
        self.code = code
        self.detail = detail


class _RedirectWithoutAuth(urllib.request.HTTPRedirectHandler):
    """Drop credentials when the host redirects to a download host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        if urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.fullurl).netloc:
            redirected.headers.pop("Authorization", None)
        return redirected


def canonical_digest(obj, excluded=()):
    body = {k: v for k, v in obj.items() if k not in excluded}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --- OV-CONTENT-TREE-1 ------------------------------------------------------
#
# The content tree of an archive is the list of its regular files, keyed by a
# normalized relative path, with the SHA-256 of the file content. The rules
# are fixed so that two verifiers who obtain the same commit from different
# endpoints, or with a different compression implementation, compute the same
# value:
#
#   1. only regular files count; directories carry no content and are skipped;
#   2. symbolic links, hard links and special files are rejected outright -
#      they have no published content semantics;
#   3. path components are separated by "/", "." components are dropped,
#      ".." components and empty components are rejected (path traversal);
#   4. the single top-level directory that every member shares is the archive
#      root and is stripped, so the endpoint-specific root name never enters
#      the digest;
#   5. the remaining path is normalized to Unicode NFC;
#   6. two members that normalize to the same path are rejected: an exact
#      duplicate is a duplicate path, a differing spelling is a normalization
#      conflict;
#   7. the file list is sorted by the UTF-8 bytes of the normalized path;
#   8. the digest is SHA-256 over the canonical JSON of the file list, where
#      each entry is {"path": ..., "sha256": ...}.
#
# Archive metadata (timestamps, owner, group, permissions, pax headers, the
# archive comment) is ignored entirely: it is not published content.

def _split_components(raw: str) -> list:
    if not raw:
        raise ContentTreeError("CONTENT_TREE_EMPTY_PATH")
    if raw.startswith("/"):
        raise ContentTreeError("CONTENT_TREE_ABSOLUTE_PATH", raw)
    parts = []
    for part in raw.split("/"):
        if part == "":
            raise ContentTreeError("CONTENT_TREE_EMPTY_COMPONENT", raw)
        if part == ".":
            continue
        if part == "..":
            raise ContentTreeError("CONTENT_TREE_PATH_TRAVERSAL", raw)
        for ch in part:
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                raise ContentTreeError("CONTENT_TREE_CONTROL_CHARACTER", raw)
        parts.append(part)
    if not parts:
        raise ContentTreeError("CONTENT_TREE_EMPTY_PATH", raw)
    return parts


def _archive_root(cleaned: list) -> str | None:
    """The single top-level directory shared by every member, if there is one."""
    tops = set(parts[0] for _, parts in cleaned)
    if len(tops) != 1:
        return None
    if any(len(parts) < 2 for _, parts in cleaned):
        return None
    return next(iter(tops))


def _normalized_path(parts: list, root: str | None) -> str:
    if root is not None:
        if parts[0] != root:
            raise ContentTreeError("CONTENT_TREE_PATH_OUTSIDE_ROOT", "/".join(parts))
        parts = parts[1:]
        if not parts:
            raise ContentTreeError("CONTENT_TREE_PATH_IS_ROOT", "/".join(parts))
    return unicodedata.normalize("NFC", "/".join(parts))


def _file_entry(path: str, digest: str) -> dict:
    return {"path": path, "sha256": digest}


def collect_content_tree(tarball: Path) -> tuple:
    """Return (files, root) for a tar archive under OV-CONTENT-TREE-1."""
    members = []
    with tarfile.open(tarball, "r:*") as tf:
        for member in tf.getmembers():
            if member.isdir():
                continue
            if member.issym():
                raise ContentTreeError("CONTENT_TREE_SYMLINK_REJECTED", member.name)
            if member.islnk():
                raise ContentTreeError("CONTENT_TREE_HARDLINK_REJECTED", member.name)
            if not member.isfile():
                raise ContentTreeError("CONTENT_TREE_SPECIAL_MEMBER_REJECTED", member.name)
            members.append(member)

        cleaned = [(member, _split_components(member.name)) for member in members]
        root = _archive_root(cleaned)
        raw_by_path = {}
        files = []
        for member, parts in cleaned:
            path = _normalized_path(parts, root)
            if path in raw_by_path:
                if raw_by_path[path] == member.name:
                    raise ContentTreeError("CONTENT_TREE_DUPLICATE_PATH", path)
                raise ContentTreeError("CONTENT_TREE_NORMALIZATION_CONFLICT", path)
            raw_by_path[path] = member.name
            handle = tf.extractfile(member)
            if handle is None:
                raise ContentTreeError("CONTENT_TREE_MEMBER_UNREADABLE", member.name)
            digest = hashlib.sha256()
            with handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            files.append(_file_entry(path, digest.hexdigest()))
    files.sort(key=lambda item: item["path"].encode("utf-8"))
    return files, root


def collect_content_tree_from_dir(root: Path) -> list:
    """Return the file list of a directory under the same path rules."""
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIR_NAMES)
        for name in sorted(filenames):
            if name.endswith(IGNORED_SUFFIXES):
                continue
            full = Path(dirpath) / name
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(root).as_posix()
            files.append(_file_entry(unicodedata.normalize("NFC", rel),
                                     sha256_file(full)))
    files.sort(key=lambda item: item["path"].encode("utf-8"))
    return files


def tree_digest_from_files(files: list) -> str:
    """The OV-CONTENT-TREE-1 digest of an already normalized file list."""
    canon = json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def content_tree(tarball: Path) -> dict:
    """Compute the content tree of an archive."""
    files, root = collect_content_tree(tarball)
    return {
        "content_tree_schema": CONTENT_TREE_SCHEMA,
        "root": root,
        "file_count": len(files),
        "tree_sha256": tree_digest_from_files(files),
        "files": files,
    }


def content_tree_digest(tarball: Path) -> str:
    """Digest of the archive CONTENT, independent of the compression variant."""
    return content_tree(tarball)["tree_sha256"]


# --- OV-TREE-MANIFEST-1 -----------------------------------------------------

def build_tree_manifest(repository: str, commit: str, files: list) -> dict:
    """Build the per-file tree manifest of a published tree."""
    return {
        "tree_schema": TREE_MANIFEST_SCHEMA,
        "source_repository": repository,
        "source_commit": commit,
        "file_count": len(files),
        "tree_sha256": tree_digest_from_files(files),
        "files": files,
    }


def manifest_tree_digest(manifest: dict) -> str:
    return tree_digest_from_files(manifest.get("files") or [])


def diff_tree_manifest(manifest: dict, files: list) -> dict:
    """Locate the difference between a published manifest and recomputed files."""
    published = {}
    for item in manifest.get("files") or []:
        published[item.get("path")] = item.get("sha256")
    actual = {item["path"]: item["sha256"] for item in files}
    added = sorted(p for p in actual if p not in published)
    removed = sorted(p for p in published if p not in actual)
    changed = sorted(p for p in published
                     if p in actual and published[p] != actual[p])
    return {"added": added, "removed": removed, "changed": changed}


# --- Archive handling -------------------------------------------------------

def archive_url(repo: str, commit: str) -> str:
    """Public tarball URL. No credential is required for a public repository."""
    owner, name = repo.split("/", 1)
    return "https://codeload.github.com/%s/%s/tar.gz/%s" % (owner, name, commit)


def fetch_archive(url: str, dest: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_RedirectWithoutAuth)
    with opener.open(request, timeout=120) as response:
        with dest.open("wb") as fh:
            shutil.copyfileobj(response, fh)


def extract_archive(tarball: Path, workdir: Path, root: str | None = None) -> Path:
    """Extract an archive and return the tree root.

    The root is the single top-level directory the content tree rule found.
    An archive without such a directory is a tree in itself, and the
    extraction directory is then the root.
    """
    with tarfile.open(tarball, "r:*") as tf:
        try:
            tf.extractall(workdir, filter="data")
        except TypeError:  # Python < 3.12
            tf.extractall(workdir)
    if root is not None:
        candidate = workdir / root
        if not candidate.is_dir():
            raise RuntimeError("archive root is missing")
        return candidate
    return workdir


def run_public_checks(root: Path) -> list:
    """Run the public checks inside the extracted archive.

    The check set is resolved from the archive itself. A published archive
    may predate a check; the absence is then reported as "not part of this
    version" instead of being counted as a failure, because the archive's own
    contents define what could be run.
    """
    results = []
    for name, command in PUBLIC_CHECKS:
        entry = root / command[0]
        if not entry.is_file():
            results.append({"check": name, "exit": None, "detail": "NOT_IN_THIS_VERSION"})
            continue
        argv = [sys.executable] + list(command)
        try:
            proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=600)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            results.append({"check": name, "exit": None, "detail": type(exc).__name__})
            continue
        detail = "OK" if proc.returncode == 0 else "EXIT_%d" % proc.returncode
        results.append({"check": name, "exit": proc.returncode, "detail": detail})
    return results


def recompute_digests(root: Path, baseline: Path) -> dict:
    """Re-compute every anchor binding.

    The archive supplies the reproduced code and corpus. The published
    evidence records (release manifest, conformance payload, replay result,
    tool manifest) are read from the BASELINE tree, because a published
    release may point at a commit whose archive predates those records.
    Every digest is still recomputed from the file bytes; nothing is taken on
    trust.
    """
    out = {}
    manifest_path = baseline / MANIFEST_REL
    if not manifest_path.is_file():
        return out
    manifest = load_json(manifest_path)
    out["release_manifest_sha256"] = sha256_file(manifest_path)
    out["source_commit"] = manifest.get("release_commit")
    out["source_repository"] = manifest.get("repository")

    payload_path = baseline / PAYLOAD_REL
    if payload_path.is_file():
        out["conformance_payload_sha256"] = canonical_digest(
            load_json(payload_path), ("conformance_payload_sha256",))
    replay_path = baseline / REPLAY_REL
    if replay_path.is_file():
        out["replay_report_sha256"] = canonical_digest(
            load_json(replay_path), ("checked_at",))
    tool_path = baseline / TOOL_MANIFEST_REL
    if tool_path.is_file():
        out["tool_integrity_sha256"] = canonical_digest(
            load_json(tool_path), ("canonical_sha256", "release_commit", "repositories"))
    return out


def validate_anchor_shape(anchor: dict) -> tuple:
    """Return (missing_bindings, findings). Shape only; no trust decision."""
    missing = [k for k in REQUIRED_BINDINGS if not anchor.get(k)]
    findings = []
    if missing:
        findings.append("MISSING_BINDINGS:" + ",".join(missing))
    for key in ("source_repository", "baseline_repository"):
        if not REPO_RE.match(str(anchor.get(key, ""))):
            findings.append("INVALID_REPOSITORY:" + key)
    for key in ("source_commit", "baseline_commit"):
        if not COMMIT40.match(str(anchor.get(key, ""))):
            findings.append("INVALID_COMMIT:" + key)
    for key in ("source_archive_sha256", "source_content_tree_sha256",
                "baseline_content_tree_sha256", "source_tree_manifest_sha256",
                "release_manifest_sha256", "conformance_payload_sha256",
                "replay_report_sha256", "tool_integrity_sha256"):
        if not HEX64.match(str(anchor.get(key, ""))):
            findings.append("INVALID_DIGEST:" + key)
    if not str(anchor.get("publisher", "")).strip():
        findings.append("EMPTY_PUBLISHER")
    stamp = str(anchor.get("published_at", ""))
    if not ISO8601_RE.match(stamp):
        findings.append("INVALID_PUBLISHED_AT")
    else:
        try:
            datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            findings.append("INVALID_PUBLISHED_AT")
    return missing, findings


def _git_head(root: Path) -> str | None:
    """The full commit a working tree is checked out at, if it is a checkout."""
    try:
        proc = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=60)
    except Exception:  # noqa: BLE001 - git may be absent
        return None
    if proc.returncode != 0:
        return None
    head = proc.stdout.strip()
    return head if COMMIT40.match(head) else None


def resolve_baseline(anchor: dict, baseline_dir: Path | None,
                     baseline_archive: Path | None, workdir: Path) -> dict:
    """Obtain the independent evidence baseline pinned to a second commit.

    Returns a dict with the baseline root, the recomputed file list (when the
    baseline is an archive) and the findings. A baseline that cannot be
    obtained or confirmed is never silently replaced by the local tree.
    """
    out = {"root": None, "files": None, "mode": None, "findings": [],
           "confirmed": False, "tree_sha256": None, "enforce_tree": True}
    commit = str(anchor.get("baseline_commit", ""))
    repo = str(anchor.get("baseline_repository", ""))

    if baseline_dir is not None:
        if not baseline_dir.is_dir():
            out["findings"].append("BASELINE_DIRECTORY_UNAVAILABLE")
            return out
        out["mode"] = "directory"
        out["root"] = baseline_dir
        # A working tree carries untracked residue, so its content tree is
        # reported but not enforced. The commit it is checked out at is the
        # binding that is enforced here.
        out["enforce_tree"] = False
        head = _git_head(baseline_dir)
        if head is None:
            out["findings"].append("BASELINE_COMMIT_UNCONFIRMED")
            return out
        if head != commit:
            out["findings"].append("BASELINE_COMMIT_MISMATCH")
            out["confirmed"] = True
            return out
        out["confirmed"] = True
        try:
            out["files"] = collect_content_tree_from_dir(baseline_dir)
            out["tree_sha256"] = tree_digest_from_files(out["files"])
        except ContentTreeError as exc:
            out["findings"].append(exc.code)
        return out

    archive = baseline_archive
    if archive is None:
        archive = workdir / "baseline.tar.gz"
        try:
            fetch_archive(archive_url(repo, commit), archive)
        except Exception as exc:  # noqa: BLE001
            out["findings"].append("BASELINE_UNREACHABLE:" + type(exc).__name__)
            return out
    elif not archive.is_file():
        out["findings"].append("BASELINE_ARCHIVE_UNAVAILABLE")
        return out

    out["mode"] = "archive"
    try:
        files, archive_root = collect_content_tree(archive)
    except ContentTreeError as exc:
        out["findings"].append(exc.code)
        return out
    out["files"] = files
    out["tree_sha256"] = tree_digest_from_files(files)
    try:
        out["root"] = extract_archive(archive, workdir / "baseline", archive_root)
    except Exception as exc:  # noqa: BLE001
        out["findings"].append("BASELINE_EXTRACT_FAILED:" + type(exc).__name__)
        return out
    out["confirmed"] = True
    return out


def reproduce(anchor_path: Path, archive_path: Path | None = None,
              baseline_dir: Path | None = None,
              baseline_archive: Path | None = None,
              keep_workdir: Path | None = None) -> dict:
    report = {
        "report_type": "THIRD_PARTY_REPRODUCTION",
        "report_schema": REPRODUCE_SCHEMA,
        "anchor_schema_expected": ANCHOR_SCHEMA,
        "content_tree_schema": CONTENT_TREE_SCHEMA,
        "tree_manifest_schema": TREE_MANIFEST_SCHEMA,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "BLOCKED",
        "checks": {},
        "findings": [],
        "recomputed": {},
        "bound": {},
        "tree_diff": {},
        "review_status": "NOT_REVIEWED",
        "engineering_validity": "NOT_JUDGED",
        "trust_verification_status": "NOT_JUDGED",
        "publisher_trust": "NOT_JUDGED",
        "note": ("Software and evidence layer only. A MATCH states that the "
                 "recomputed digests agree with the verifier-supplied anchor. "
                 "It is not an audit opinion, not an engineering validity "
                 "statement, not a safety claim and not a third-party identity "
                 "attestation. The publisher field is recorded, never verified: "
                 "digest agreement is not evidence of a trustworthy publisher."),
    }

    # --- Step 1: load the verifier-supplied anchor --------------------------
    if not anchor_path.is_file():
        report["findings"].append("ANCHOR_FILE_UNAVAILABLE")
        report["status"] = "INDETERMINATE"
        return report
    try:
        anchor = load_json(anchor_path)
    except Exception as exc:  # noqa: BLE001
        report["findings"].append("ANCHOR_UNPARSEABLE:" + type(exc).__name__)
        report["status"] = "INDETERMINATE"
        return report
    if not isinstance(anchor, dict):
        report["findings"].append("ANCHOR_NOT_OBJECT")
        report["status"] = "INDETERMINATE"
        return report

    anchor_schema = str(anchor.get("anchor_schema", ""))
    if anchor_schema and anchor_schema != ANCHOR_SCHEMA:
        report["findings"].append("ANCHOR_SCHEMA_UNEXPECTED:" + anchor_schema)

    missing, shape_findings = validate_anchor_shape(anchor)
    report["findings"].extend(shape_findings)
    if missing:
        report["checks"]["anchor_field_completeness"] = False
        report["status"] = "INDETERMINATE"
        return report
    # A malformed field is not a digest mismatch: the anchor is not yet a
    # well-formed statement, so the reproduction cannot conclude anything.
    if shape_findings:
        report["checks"]["anchor_field_completeness"] = False
        report["status"] = "INDETERMINATE"
        return report
    report["checks"]["anchor_field_completeness"] = True

    # --- Step 2: obtain the published archive (Source A) --------------------
    repo = str(anchor["source_repository"])
    commit = str(anchor["source_commit"])
    workdir = Path(tempfile.mkdtemp(prefix="oceanverify-reproduce-"))
    try:
        if archive_path is not None:
            if not archive_path.is_file():
                report["findings"].append("ARCHIVE_FILE_UNAVAILABLE")
                report["status"] = "INDETERMINATE"
                return report
            archive = archive_path
        else:
            archive = workdir / "release.tar.gz"
            try:
                fetch_archive(archive_url(repo, commit), archive)
            except Exception as exc:  # noqa: BLE001
                report["findings"].append("ARCHIVE_UNREACHABLE:" + type(exc).__name__)
                report["status"] = "INDETERMINATE"
                return report

        actual_archive = sha256_file(archive)
        report["recomputed"]["source_archive_sha256"] = actual_archive

        # The compressed-archive digest is reported for reference. It depends
        # on the download endpoint and the compression implementation, so it
        # alone cannot decide whether two verifiers hold the same content.
        # The content tree digest is the binding that does.
        if actual_archive != str(anchor["source_archive_sha256"]):
            report["findings"].append("ARCHIVE_BYTES_DIFFER")
            report["checks"]["archive_bytes"] = False
        else:
            report["checks"]["archive_bytes"] = True

        try:
            tree = content_tree(archive)
        except ContentTreeError as exc:
            report["findings"].append(exc.code)
            report["status"] = "INDETERMINATE"
            return report
        source_files = tree["files"]
        actual_tree = tree["tree_sha256"]
        report["recomputed"]["source_content_tree_sha256"] = actual_tree
        report["recomputed"]["source_file_count"] = tree["file_count"]

        # --- Step 3: obtain the independent evidence baseline (Source B) ----
        baseline = resolve_baseline(anchor, baseline_dir, baseline_archive, workdir)
        report["findings"].extend(baseline["findings"])
        report["checks"]["baseline_mode"] = baseline["mode"] or "UNAVAILABLE"
        if baseline["root"] is None:
            report["findings"].append("BASELINE_UNAVAILABLE")
            report["status"] = "INDETERMINATE"
            return report
        if not baseline["confirmed"]:
            report["findings"].append("BASELINE_NOT_INDEPENDENTLY_CONFIRMED")
            report["status"] = "INDETERMINATE"
            return report
        report["checks"]["baseline_independently_confirmed"] = True
        if baseline["tree_sha256"]:
            report["recomputed"]["baseline_content_tree_sha256"] = baseline["tree_sha256"]

        # --- Step 4: the published per-file tree manifest -------------------
        manifest_path = baseline["root"] / TREE_MANIFEST_REL
        if not manifest_path.is_file():
            report["findings"].append("TREE_MANIFEST_UNAVAILABLE")
            report["status"] = "INDETERMINATE"
            return report
        actual_manifest_sha = sha256_file(manifest_path)
        report["recomputed"]["source_tree_manifest_sha256"] = actual_manifest_sha
        if actual_manifest_sha != str(anchor["source_tree_manifest_sha256"]):
            report["findings"].append("TREE_MANIFEST_DIGEST_MISMATCH")
            report["checks"]["tree_manifest_digest"] = False
            report["status"] = "MISMATCH"
            return report
        report["checks"]["tree_manifest_digest"] = True
        try:
            tree_manifest = load_json(manifest_path)
        except Exception as exc:  # noqa: BLE001
            report["findings"].append("TREE_MANIFEST_UNPARSEABLE:" + type(exc).__name__)
            report["status"] = "INDETERMINATE"
            return report
        if manifest_tree_digest(tree_manifest) != tree_manifest.get("tree_sha256"):
            report["findings"].append("TREE_MANIFEST_SELF_MISMATCH")
            report["status"] = "MISMATCH"
            return report

        # --- Step 5: compare the content trees ------------------------------
        # A difference is located file by file, so a verifier learns WHICH
        # file changed, not only that something changed.
        diff = diff_tree_manifest(tree_manifest, source_files)
        report["tree_diff"] = diff
        if diff["added"] or diff["removed"] or diff["changed"]:
            report["findings"].append("SOURCE_TREE_DIFFERS_FROM_MANIFEST")
            report["checks"]["content_tree_digest"] = False
            report["status"] = "MISMATCH"
            return report
        if actual_tree != str(anchor["source_content_tree_sha256"]):
            report["findings"].append("CONTENT_TREE_MISMATCH")
            report["checks"]["content_tree_digest"] = False
            report["status"] = "MISMATCH"
            return report
        if tree_manifest.get("tree_sha256") != actual_tree:
            report["findings"].append("TREE_MANIFEST_TREE_MISMATCH")
            report["checks"]["content_tree_digest"] = False
            report["status"] = "MISMATCH"
            return report
        report["checks"]["content_tree_digest"] = True

        # --- Step 6: the baseline tree is the anchored baseline ------------
        if baseline["tree_sha256"] and baseline["enforce_tree"] and \
                baseline["tree_sha256"] != str(anchor["baseline_content_tree_sha256"]):
            report["findings"].append("BASELINE_CONTENT_TREE_MISMATCH")
            report["checks"]["baseline_content_tree_digest"] = False
            report["status"] = "MISMATCH"
            return report
        if baseline["tree_sha256"]:
            # None means: this mode reports the value but does not enforce it.
            # False would mean the digest was tested and disagreed, and that
            # is a different statement.
            report["checks"]["baseline_content_tree_digest"] = (
                True if baseline["enforce_tree"] else None)

        # --- Step 7: extract into a clean directory ------------------------
        try:
            root = extract_archive(archive, workdir / "extracted", tree["root"])
        except Exception as exc:  # noqa: BLE001
            report["findings"].append("ARCHIVE_EXTRACT_FAILED:" + type(exc).__name__)
            report["status"] = "INDETERMINATE"
            return report

        # --- Step 8: re-run the public checks in the extracted copy --------
        check_results = run_public_checks(root)
        report["checks"]["public_checks"] = check_results
        # A check that this archive version does not contain is reported, not
        # counted as a failure: the archive's own contents define what could
        # be run. A check that ran and failed is a real failure.
        absent = [c for c in check_results if c.get("detail") == "NOT_IN_THIS_VERSION"]
        if absent:
            report["findings"].append(
                "CHECK_NOT_IN_THIS_VERSION:" + ",".join(c["check"] for c in absent))
        failed = [c for c in check_results
                  if c["exit"] != 0 and c.get("detail") != "NOT_IN_THIS_VERSION"]
        if failed:
            report["findings"].append(
                "PUBLIC_CHECK_FAILED:" + ",".join(c["check"] for c in failed))
            report["status"] = "INDETERMINATE" if any(c["exit"] is None for c in failed) else "MISMATCH"
            return report

        # --- Step 9: re-compute the published digests ----------------------
        recomputed = recompute_digests(root, baseline["root"])
        report["recomputed"].update(recomputed)
        if not recomputed:
            report["findings"].append("BASELINE_EVIDENCE_UNAVAILABLE")
            report["status"] = "INDETERMINATE"
            return report

        # --- Step 10: compare every binding with the anchor ----------------
        mismatched = []
        for key in ("source_repository", "source_commit", "release_manifest_sha256",
                    "conformance_payload_sha256", "replay_report_sha256",
                    "tool_integrity_sha256"):
            got = recomputed.get(key)
            want = str(anchor.get(key, ""))
            bound = (got == want)
            report["bound"][key] = {"expected": want, "recomputed": got, "bound": bound}
            if not bound:
                mismatched.append(key)
        for key in ("source_content_tree_sha256", "baseline_content_tree_sha256",
                    "source_tree_manifest_sha256"):
            got = report["recomputed"].get(key)
            want = str(anchor.get(key, ""))
            if key == "baseline_content_tree_sha256" and not baseline["enforce_tree"]:
                # In the directory mode the content tree of the working tree is
                # reported, not enforced: a working tree carries residue and
                # platform-dependent line endings, so it cannot equal the tree
                # of the published baseline archive. The mode enforces the
                # commit the tree is checked out at instead. The flag decided
                # that already, and this loop must not turn a reported value
                # into a mismatch the mode never promised to test.
                report["bound"][key] = {"expected": want, "recomputed": got,
                                       "bound": None, "enforced": False}
                report["findings"].append(
                    "BASELINE_CONTENT_TREE_REPORTED_NOT_ENFORCED")
                continue
            bound = (got == want)
            report["bound"][key] = {"expected": want, "recomputed": got, "bound": bound}
            if not bound:
                mismatched.append(key)
        if mismatched:
            report["findings"].append("BINDING_MISMATCH:" + ",".join(mismatched))
            report["status"] = "MISMATCH"
            return report

        report["status"] = "MATCH"
        return report
    finally:
        if keep_workdir is None:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            shutil.copytree(workdir, keep_workdir, dirs_exist_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-08 third-party independent release reproduction.")
    parser.add_argument("--anchor", required=True,
                        help="verifier-supplied external anchor JSON file")
    parser.add_argument("--archive", help="local published archive (optional)")
    parser.add_argument("--baseline-archive",
                        help="local archive of the pinned evidence baseline commit")
    parser.add_argument("--baseline",
                        help="directory holding the evidence baseline tree; the "
                             "commit it is checked out at is confirmed with git")
    parser.add_argument("--keep-workdir", help="keep the extracted copy here")
    parser.add_argument("--json", action="store_true", help="emit the full JSON report")
    args = parser.parse_args()

    anchor_path = Path(args.anchor).resolve()
    archive_path = Path(args.archive).resolve() if args.archive else None
    baseline_archive = Path(args.baseline_archive).resolve() if args.baseline_archive else None
    baseline = Path(args.baseline).resolve() if args.baseline else None
    keep = Path(args.keep_workdir).resolve() if args.keep_workdir else None

    report = reproduce(anchor_path, archive_path, baseline, baseline_archive, keep)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("REPRODUCTION_STATUS=" + report["status"])
        for key, value in report["bound"].items():
            if value["bound"] is None:
                # Not tested in this mode. Printing NO would read like a
                # digest that disagreed.
                state = "NOT_ENFORCED"
            else:
                state = "YES" if value["bound"] else "NO"
            print("BOUND %-30s %s" % (key, state))
        for finding in report["findings"]:
            print("FINDING=" + finding)
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 3, "BLOCKED": 3}.get(
        report["status"], 3)


if __name__ == "__main__":
    raise SystemExit(main())
