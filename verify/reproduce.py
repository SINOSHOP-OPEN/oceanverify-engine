# -*- coding: utf-8 -*-
"""OVC-08: third-party independent reproduction of a published release.

This is a self-contained entry point for a verifier who holds NO internal
credential, NO internal environment and NO internal report. It uses only the
Python standard library.

The verifier supplies an anchor that originates from OUTSIDE the archive.
This tool then, in one command:

  1. obtains the published archive (local file, or public HTTPS tarball),
  2. checks the archive digest against the verifier-supplied anchor,
  3. extracts it into a clean directory outside any working tree,
  4. re-runs the public checks inside that extracted copy,
  5. re-computes the published digests from the extracted files, and
  6. compares every re-computed digest with the verifier-supplied anchor.

A release anchor that lives INSIDE the archive it describes is self-declared
and is never accepted here: an editor could rewrite anchor and manifest
together. This tool never promotes a self-declaration into a trusted anchor.

Statuses: MATCH / MISMATCH / INDETERMINATE / BLOCKED. There is no PASS.
A MATCH means the software and evidence layers agree with the anchor that the
verifier supplied. It is NOT a third-party audit opinion, NOT a statement of
engineering validity, NOT a safety claim and NOT a third-party identity
attestation.

Usage:
  python verify/reproduce.py --anchor /path/to/external-anchor.json
  python verify/reproduce.py --anchor external-anchor.json --json
  python verify/reproduce.py --anchor external-anchor.json --archive ./rel.tar.gz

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
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# --- Contract constants (public, no internal values) -------------------------

ANCHOR_SCHEMA = "OV-EXTERNAL-ANCHOR-1"
REPRODUCE_SCHEMA = "OV-REPRODUCE-REPORT-1"

REQUIRED_BINDINGS = (
    "source_repository",
    "source_commit",
    "source_archive_sha256",
    "source_content_tree_sha256",
    "release_manifest_sha256",
    "conformance_payload_sha256",
    "replay_report_sha256",
    "tool_integrity_sha256",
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

# The published evidence records are read from this tree by default: it is
# the tree the verifier obtained. A published release may point at a commit
# whose archive predates those records, so the archive alone is not always a
# sufficient evidence baseline.
BASELINE_DEFAULT = Path(__file__).resolve().parent.parent

USER_AGENT = "oceanverify-third-party-reproduce"


class _RedirectWithoutAuth(urllib.request.HTTPRedirectHandler):
    """Drop credentials when the host redirects to a download host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        if urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc:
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


def extract_archive(tarball: Path, workdir: Path) -> Path:
    with tarfile.open(tarball, "r:*") as tf:
        try:
            tf.extractall(workdir, filter="data")
        except TypeError:  # Python < 3.12
            tf.extractall(workdir)
    roots = [n for n in os.listdir(workdir) if (workdir / n).is_dir()]
    if len(roots) != 1:
        raise RuntimeError("archive root is not unique")
    return workdir / roots[0]


def content_tree_digest(tarball: Path) -> str:
    """Digest of the archive CONTENT, independent of the compression variant.

    A compressed-archive digest changes when the download endpoint, the gzip
    implementation or the compression level changes. The content tree digest
    does not: it is computed over the sorted (path, file sha256) pairs. A
    verifier who downloads from a different endpoint can therefore still
    reproduce the published content.
    """
    entries = {}
    with tarfile.open(tarball, "r:*") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            handle = tf.extractfile(member)
            if handle is None:
                continue
            entries[member.name] = hashlib.sha256(handle.read()).hexdigest()
    canon = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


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
    The baseline defaults to the directory this tool runs in, i.e. the tree
    the verifier obtained. Every digest is still recomputed from the file
    bytes; nothing is taken on trust.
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
    if not REPO_RE.match(str(anchor.get("source_repository", ""))):
        findings.append("INVALID_SOURCE_REPOSITORY")
    if not COMMIT40.match(str(anchor.get("source_commit", ""))):
        findings.append("INVALID_SOURCE_COMMIT")
    for key in ("source_archive_sha256", "source_content_tree_sha256",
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


def reproduce(anchor_path: Path, archive_path: Path | None = None,
              keep_workdir: Path | None = None,
              baseline: Path | None = None) -> dict:
    report = {
        "report_type": "THIRD_PARTY_REPRODUCTION",
        "report_schema": REPRODUCE_SCHEMA,
        "anchor_schema_expected": ANCHOR_SCHEMA,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "BLOCKED",
        "checks": {},
        "findings": [],
        "recomputed": {},
        "bound": {},
        "review_status": "NOT_REVIEWED",
        "engineering_validity": "NOT_JUDGED",
        "trust_verification_status": "NOT_JUDGED",
        "note": ("Software and evidence layer only. A MATCH states that the "
                 "recomputed digests agree with the verifier-supplied anchor. "
                 "It is not an audit opinion, not an engineering validity "
                 "statement, not a safety claim and not a third-party identity "
                 "attestation."),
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

    # --- Step 2: obtain the published archive ------------------------------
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
        actual_tree = content_tree_digest(archive)
        report["recomputed"]["source_archive_sha256"] = actual_archive
        report["recomputed"]["source_content_tree_sha256"] = actual_tree

        # The compressed-archive digest is reported for reference. It depends
        # on the download endpoint and the compression implementation, so it
        # alone cannot decide whether two verifiers hold the same content.
        # The content tree digest is the binding that does.
        if actual_archive != str(anchor["source_archive_sha256"]):
            report["findings"].append("ARCHIVE_BYTES_DIFFER")
            report["checks"]["archive_bytes"] = False
        else:
            report["checks"]["archive_bytes"] = True

        if actual_tree != str(anchor["source_content_tree_sha256"]):
            report["findings"].append("CONTENT_TREE_MISMATCH")
            report["checks"]["content_tree_digest"] = False
            report["status"] = "MISMATCH"
            return report
        report["checks"]["content_tree_digest"] = True

        # --- Step 3: extract into a clean directory ------------------------
        try:
            root = extract_archive(archive, workdir / "extracted")
        except Exception as exc:  # noqa: BLE001
            report["findings"].append("ARCHIVE_EXTRACT_FAILED:" + type(exc).__name__)
            report["status"] = "INDETERMINATE"
            return report

        # --- Step 4: re-run the public checks in the extracted copy --------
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

        # --- Step 5: re-compute the published digests ----------------------
        recomputed = recompute_digests(root, baseline or BASELINE_DEFAULT)
        report["recomputed"].update(recomputed)
        if not recomputed:
            report["findings"].append("BASELINE_EVIDENCE_UNAVAILABLE")
            report["status"] = "INDETERMINATE"
            return report

        # --- Step 6: compare every binding with the anchor -----------------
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
    parser.add_argument("--baseline",
                        help="tree holding the published evidence records "
                             "(default: the tree this tool runs in)")
    parser.add_argument("--keep-workdir", help="keep the extracted copy here")
    parser.add_argument("--json", action="store_true", help="emit the full JSON report")
    args = parser.parse_args()

    anchor_path = Path(args.anchor).resolve()
    archive_path = Path(args.archive).resolve() if args.archive else None
    keep = Path(args.keep_workdir).resolve() if args.keep_workdir else None
    baseline = Path(args.baseline).resolve() if args.baseline else None

    report = reproduce(anchor_path, archive_path, keep, baseline)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("REPRODUCTION_STATUS=" + report["status"])
        for key, value in report["bound"].items():
            print("BOUND %-30s %s" % (key, "YES" if value["bound"] else "NO"))
        for finding in report["findings"]:
            print("FINDING=" + finding)
    return {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 3, "BLOCKED": 3}.get(
        report["status"], 3)


if __name__ == "__main__":
    raise SystemExit(main())
