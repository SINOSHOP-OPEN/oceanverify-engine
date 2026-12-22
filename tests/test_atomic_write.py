"""OVC-11 round 28 (R28-03): generation replaces files atomically.

Round 27 saw a test race: a rebuild rewrote a shared published record while a
test read it, so the reader observed an intermediate digest. The generator
write path now writes a temporary file in the same directory and renames it
over the target. A concurrent reader sees either the complete old bytes or the
complete new bytes, never a partial file. No temporary file is left behind on
success or on failure.

Only the Python standard library is used. No network, no credentials.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import atomic_write as aw  # noqa: E402


def test_atomic_write_produces_exact_bytes(tmp_path):
    target = tmp_path / "reports" / "release" / "file.json"
    aw.atomic_write_bytes(target, b'{"a": 1}\n')
    assert target.read_bytes() == b'{"a": 1}\n'


def test_atomic_write_replaces_an_existing_file(tmp_path):
    target = tmp_path / "file.json"
    aw.atomic_write_bytes(target, b"old")
    aw.atomic_write_bytes(target, b"new")
    assert target.read_bytes() == b"new"


def test_atomic_write_leaves_no_temporary_file(tmp_path):
    target = tmp_path / "file.json"
    aw.atomic_write_bytes(target, b"data")
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".atomic-")]
    assert leftovers == []


def test_atomic_write_creates_the_parent_directory(tmp_path):
    target = tmp_path / "a" / "b" / "c" / "file.json"
    aw.atomic_write_bytes(target, b"nested")
    assert target.read_bytes() == b"nested"
