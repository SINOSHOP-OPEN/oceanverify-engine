"""OVC-11 round 27 (R27-01): each binding digest names its raw evidence.

The binding record must map every digest field to the exact raw evidence file
it is read from and restate that file's byte SHA-256. A changed source pointer
or a stale evidence digest makes the report name a different object than it
claims, and must be a mismatch. The derived status must never be made to
point at a file, because that would let a declared field decide the verdict.

Only the Python standard library is used. No network, no credentials.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import verify_anchor_binding as binding  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _sandbox(tmp_path: Path) -> Path:
    base = tmp_path / "repo"
    rels = [binding.BINDING_REL, binding.PUBLICATION_REL,
            binding.BUNDLE_MANIFEST_REL, binding.TIMESTAMP_REL,
            binding.PRESERVATION_REL, binding.RELEASE_ANCHOR_REL]
    rels += list(binding.EVIDENCE_SOURCE_FIELDS.values())
    for rel in dict.fromkeys(rels):
        dest = base / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    return base


def _write(base: Path, rel: str, obj: dict) -> None:
    path = base / rel
    path.write_bytes((json.dumps(obj, ensure_ascii=False, sort_keys=True,
                                 indent=2) + "\n").encode("utf-8"))


def _read(base: Path, rel: str) -> dict:
    return json.loads((base / rel).read_text(encoding="utf-8"))


def test_the_published_source_map_is_current_and_stays_undecided():
    status, findings, fields, detail = binding.check(ROOT)
    assert findings == []
    assert status == "INDETERMINATE"
    record = _read(ROOT, binding.BINDING_REL)
    sources = record["evidence_sources"]
    for name, rel in binding.EVIDENCE_SOURCE_FIELDS.items():
        entry = sources[name]
        assert entry["evidence_file"] == rel
        actual = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        assert entry["evidence_source_sha256"] == actual
    assert sources["anchor_binding_status"]["evidence_file"] is None
    assert sources["anchor_binding_status"]["evidence_source_sha256"] is None


def test_a_missing_source_map_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record.pop("evidence_sources", None)
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert "EVIDENCE_SOURCE_MAP_MISSING" in findings


def test_a_rewritten_source_pointer_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record["evidence_sources"]["witnessed_anchor_sha256"]["evidence_file"] = \
        "reports/release/release-anchor.json"
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any(item.startswith("EVIDENCE_SOURCE_PATH_MISMATCH")
               for item in findings)


def test_a_stale_evidence_digest_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record["evidence_sources"]["timestamped_object_sha256"][
        "evidence_source_sha256"] = "0" * 64
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any(item.startswith("EVIDENCE_SOURCE_DIGEST_STALE")
               for item in findings)


def test_the_derived_field_cannot_point_at_a_file(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record["evidence_sources"]["anchor_binding_status"]["evidence_file"] = \
        "reports/release/release-anchor.json"
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert "DERIVED_FIELD_MUST_NOT_POINT_AT_A_FILE" in findings


def test_an_unreadable_evidence_file_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    stamp = base / binding.TIMESTAMP_REL
    stamp.unlink()
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any(item.startswith("EVIDENCE_SOURCE_FILE_UNREADABLE")
               for item in findings)
