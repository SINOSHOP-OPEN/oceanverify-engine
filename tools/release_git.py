# -*- coding: utf-8 -*-
"""Shared access to the release objects in the local git repository.

The content tree of a published commit is computed from `git archive`, so the
tree a verifier receives from the public tarball endpoint and the tree this
repository publishes are the same object instead of two copies that may drift
apart. The same file also carries the single implementation of the
OV-CONTENT-TREE-1 rule, so the published tree manifest and the third-party
reproduction tool cannot disagree about how a tree is hashed.
"""
import importlib.util
import os
import subprocess
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
REPRODUCE_REL = "verify/reproduce.py"


def run_git(args, cwd=None, binary=False):
    """Run a git command in the repository; None when git fails."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd or BASE)] + list(args),
            capture_output=True, timeout=300)
    except Exception:  # noqa: BLE001 - git may be absent
        return None
    if proc.returncode != 0:
        return None
    if binary:
        return proc.stdout
    return proc.stdout.decode("utf-8", "replace").strip()


def commit_exists(commit) -> bool:
    return run_git(["cat-file", "-e", str(commit) + "^{commit}"]) is not None


def show_bytes(commit, rel):
    """The bytes of a file at a commit; None when it does not exist there."""
    return run_git(["show", str(commit) + ":" + rel], binary=True)


def archive_bytes(commit):
    """An uncompressed tar archive of a commit; None when git fails."""
    return run_git(["archive", "--format=tar", str(commit)], binary=True)


def load_reproduce():
    """Load the shared OV-CONTENT-TREE-1 implementation."""
    path = BASE / REPRODUCE_REL
    spec = importlib.util.spec_from_file_location("oceanverify_reproduce", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def content_tree_at(commit):
    """The OV-CONTENT-TREE-1 file list and digest of a commit."""
    reproduce = load_reproduce()
    blob = archive_bytes(commit)
    if not blob:
        return None
    handle = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
    try:
        handle.write(blob)
        handle.close()
        files, root = reproduce.collect_content_tree(Path(handle.name))
    except Exception:  # noqa: BLE001 - reported by the caller
        return None
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
    return {"files": files, "root": root,
            "tree_sha256": reproduce.tree_digest_from_files(files)}
