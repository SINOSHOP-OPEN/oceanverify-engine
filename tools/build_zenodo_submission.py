# -*- coding: utf-8 -*-
"""Assemble the package to upload to a second preservation operator domain.

The anchor bytes live outside the archive that they describe. The package is
therefore written outside the two repositories by default. Nothing here reads a
credential, contacts a service or publishes anything: it prepares files and it
checks them.

  python tools/build_zenodo_submission.py --anchor <file>
  python tools/build_zenodo_submission.py --check --out <directory>

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DEFAULT_BUNDLE = BASE / "reports" / "release" / "anchor-publication"
DEFAULT_OUT = BASE.parent / "zenodo-submission"
MANIFEST_NAME = "MANIFEST.json"
ANCHOR_NAME = "anchor-bytes.txt"


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _files(out: Path) -> list:
    result = []
    for path in sorted(out.rglob("*")):
        if path.is_file() and path.name != MANIFEST_NAME:
            result.append(str(path.relative_to(out)).replace("\\", "/"))
    return result


def _manifest(out: Path) -> dict:
    files = []
    for relative in _files(out):
        path = out / relative
        files.append({
            "path": relative,
            "size_bytes": path.stat().st_size,
            "sha256": _digest(path),
        })
    return {
        "manifest_schema": "OV-ZENODO-SUBMISSION-1",
        "description": "The files of a second preservation operator domain. The anchor bytes are outside the archive that they describe. This manifest is not a trust root and not a witness of the transparency log.",
        "files": files,
    }


def build(anchor: Path, bundle: Path, out: Path) -> tuple:
    """Write the package. Return (status, findings)."""
    findings = []
    if not anchor.is_file():
        return "BLOCKED", ["ZENODO_ANCHOR_ABSENT:%s" % anchor]
    if not bundle.is_dir():
        return "BLOCKED", ["ZENODO_BUNDLE_ABSENT:%s" % bundle]
    try:
        out.mkdir(parents=True, exist_ok=True)
        (out / "bundle").mkdir(exist_ok=True)
        shutil.copyfile(anchor, out / ANCHOR_NAME)
        for path in sorted(bundle.rglob("*")):
            if path.is_file():
                relative = path.relative_to(bundle)
                target = out / "bundle" / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
    except OSError as exc:  # noqa: BLE001 - reported as a blocked preparation
        return "BLOCKED", ["ZENODO_PACKAGE_NOT_WRITTEN:%s" % type(exc).__name__]

    anchor_digest = _digest(out / ANCHOR_NAME)
    readme = (
        "OceanVerify second preservation mirror\n"
        "======================================\n\n"
        "The file anchor-bytes.txt holds the anchor bytes outside the archive "
        "that the anchor describes. The bundle/ directory holds the offline "
        "proof package. Verify every file against MANIFEST.json before and "
        "after the upload:\n\n"
        "  python tools/build_zenodo_submission.py --check --out <directory>\n\n"
        "anchor-bytes.txt SHA-256: %s\n\n"
        "A reader needs no account and no credential. A record with a DOI is "
        "a preservation domain, not an independent witness of the "
        "transparency log, not an engineering validity statement and not a "
        "statement about the publisher. Status words are MATCH, MISMATCH, "
        "INDETERMINATE and BLOCKED, never PASS.\n" % anchor_digest)
    (out / "README.txt").write_bytes(readme.encode("utf-8"))

    manifest = _manifest(out)
    rendered = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    (out / MANIFEST_NAME).write_bytes(rendered.encode("utf-8"))
    if len(manifest["files"]) < 2:
        findings.append("ZENODO_PACKAGE_HAS_NO_BUNDLE_FILES")
    return ("MISMATCH" if findings else "MATCH"), findings


def check(out: Path) -> tuple:
    """Check a prepared package against its manifest."""
    manifest_path = out / MANIFEST_NAME
    if not manifest_path.is_file():
        return "BLOCKED", ["ZENODO_MANIFEST_ABSENT"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return "BLOCKED", ["ZENODO_MANIFEST_UNREADABLE:%s" % type(exc).__name__]
    if manifest.get("manifest_schema") != "OV-ZENODO-SUBMISSION-1":
        return "BLOCKED", ["ZENODO_MANIFEST_SCHEMA_UNEXPECTED"]

    findings = []
    on_disk = set(_files(out))
    declared = {item.get("path") for item in manifest.get("files") or []}
    for name in sorted(on_disk - declared):
        findings.append("ZENODO_FILE_NOT_IN_MANIFEST:%s" % name)
    for name in sorted(declared - on_disk):
        findings.append("ZENODO_MANIFEST_NAMES_AN_ABSENT_FILE:%s" % name)
    for item in manifest.get("files") or []:
        path = out / str(item.get("path"))
        if not path.is_file():
            continue
        if _digest(path) != item.get("sha256"):
            findings.append("ZENODO_FILE_DIGEST_CHANGED:%s" % item.get("path"))
        if path.stat().st_size != item.get("size_bytes"):
            findings.append("ZENODO_FILE_SIZE_CHANGED:%s" % item.get("path"))
    if not (out / ANCHOR_NAME).is_file():
        findings.append("ZENODO_ANCHOR_BYTES_ABSENT_FROM_THE_PACKAGE")
    return ("MISMATCH" if findings else "MATCH"), findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--anchor", help="the file of the anchor bytes")
    parser.add_argument("--bundle", help="the offline proof package")
    parser.add_argument("--out", help="the package directory")
    parser.add_argument("--check", action="store_true",
                        help="check an existing package instead of writing one")
    args = parser.parse_args()

    out = Path(args.out).resolve() if args.out else DEFAULT_OUT.resolve()
    if args.check:
        status, findings = check(out)
    else:
        if not args.anchor:
            print("ZENODO_SUBMISSION=BLOCKED")
            print("  ZENODO_ANCHOR_NOT_GIVEN")
            return 3
        anchor = Path(args.anchor).resolve()
        bundle = Path(args.bundle).resolve() if args.bundle else DEFAULT_BUNDLE
        status, findings = build(anchor, bundle, out)

    print("ZENODO_SUBMISSION=%s" % status)
    for finding in findings:
        print("  %s" % finding)
    print("VERIFICATION_STATUS=%s" % status)
    code = {"MATCH": 0, "MISMATCH": 2, "INDETERMINATE": 0, "BLOCKED": 3}[status]
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
