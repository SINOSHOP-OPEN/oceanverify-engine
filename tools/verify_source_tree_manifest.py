# -*- coding: utf-8 -*-
"""OVC-08: published source tree manifest (OV-TREE-MANIFEST-1).

The manifest lists every regular file of a published tree with the SHA-256 of
its content. Its purpose is difference localisation: a verifier who obtains a
tree that does not match learns WHICH file differs, not only that something
differs. The manifest is bound by the external anchor and therefore lives
outside the archive it describes.

The tree is computed from `git archive` of the pinned commit, so the manifest
describes the published object and not a local copy of it.

Modes:
  python tools/verify_source_tree_manifest.py --generate --commit <sha>
  python tools/verify_source_tree_manifest.py --verify

Status: MATCH / MISMATCH / INDETERMINATE. Never PASS.
Exit 0 = MATCH, 2 = MISMATCH, 3 = INDETERMINATE.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_git  # noqa: E402

MANIFEST_REL = "reports/release/source-tree-manifest.json"
DEFAULT_REPOSITORY = "SINOSHOP-OPEN/oceanverify-engine"


def generate(commit: str, repository: str, out: Path) -> int:
    if not release_git.commit_exists(commit):
        print("SOURCE_TREE_MANIFEST=INDETERMINATE")
        print("COMMIT_NOT_AVAILABLE:" + str(commit))
        return 3
    tree = release_git.content_tree_at(commit)
    if tree is None:
        print("SOURCE_TREE_MANIFEST=INDETERMINATE")
        print("TREE_NOT_COMPUTABLE:" + str(commit))
        return 3
    reproduce = release_git.load_reproduce()
    manifest = reproduce.build_tree_manifest(repository, str(commit), tree["files"])
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    print("SOURCE_TREE_MANIFEST_WRITTEN=" + str(out))
    print("TREE_SHA256=" + manifest["tree_sha256"])
    print("FILE_COUNT=%d" % manifest["file_count"])
    return 0


def verify() -> int:
    path = release_git.BASE / MANIFEST_REL
    if not path.is_file():
        print("SOURCE_TREE_MANIFEST=INDETERMINATE")
        print("TREE_MANIFEST_FILE_MISSING:" + MANIFEST_REL)
        return 3
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print("SOURCE_TREE_MANIFEST=INDETERMINATE")
        print("TREE_MANIFEST_UNPARSEABLE:" + type(exc).__name__)
        return 3

    commit = str(manifest.get("source_commit", ""))
    if not release_git.commit_exists(commit):
        print("SOURCE_TREE_MANIFEST=INDETERMINATE")
        print("COMMIT_NOT_AVAILABLE:" + commit)
        return 3
    tree = release_git.content_tree_at(commit)
    if tree is None:
        print("SOURCE_TREE_MANIFEST=INDETERMINATE")
        print("TREE_NOT_COMPUTABLE:" + commit)
        return 3

    reproduce = release_git.load_reproduce()
    problems = []
    if reproduce.manifest_tree_digest(manifest) != manifest.get("tree_sha256"):
        problems.append("manifest tree digest does not match its own file list")
    if manifest.get("tree_sha256") != tree["tree_sha256"]:
        problems.append("published tree digest differs from the tree at the commit")
    diff = reproduce.diff_tree_manifest(manifest, tree["files"])
    for key in ("added", "removed", "changed"):
        for path_value in diff[key]:
            problems.append("%s: %s" % (key, path_value))
    if manifest.get("file_count") != len(manifest.get("files") or []):
        problems.append("file_count does not match the file list")

    if problems:
        print("SOURCE_TREE_MANIFEST=MISMATCH")
        for p in problems:
            print("  FAIL:", p)
        return 2
    print("SOURCE_TREE_MANIFEST=MATCH")
    print("TREE_SHA256=" + str(manifest.get("tree_sha256")))
    print("FILE_COUNT=%d" % manifest.get("file_count", 0))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Publish or verify the per-file source tree manifest.")
    parser.add_argument("--generate", action="store_true",
                        help="write the manifest for a pinned commit")
    parser.add_argument("--verify", action="store_true",
                        help="recompute the manifest and compare it")
    parser.add_argument("--commit", help="full 40-hex commit of the published tree")
    parser.add_argument("--repository", default=DEFAULT_REPOSITORY,
                        help="owner/name the published tree belongs to")
    parser.add_argument("--out", help="output path for --generate")
    args = parser.parse_args()

    if args.generate:
        if not args.commit:
            print("SOURCE_TREE_MANIFEST=INDETERMINATE")
            print("COMMIT_REQUIRED")
            return 3
        out = Path(args.out) if args.out else (release_git.BASE / MANIFEST_REL)
        return generate(args.commit, args.repository, out)
    return verify()


if __name__ == "__main__":
    raise SystemExit(main())
