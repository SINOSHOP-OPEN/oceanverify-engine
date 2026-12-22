"""OVC-11 round 26 (R26-01): old proofs do not bind a rebuilt anchor.

The external witnesses commit to the external anchor. A release integrity
anchor that was rebuilt later has a different digest. The check must refuse a
claim that the historical proofs bind the new anchor, must refuse a report
that restates the wrong digests, and must stay undecided when the new anchor
has no witness of its own. It must never form a circular digest dependency.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import verify_anchor_binding as binding  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _sandbox(tmp_path: Path) -> Path:
    """Copy the real records into an isolated base for negative cases."""
    base = tmp_path / "repo"
    for rel in (binding.BINDING_REL, binding.PUBLICATION_REL,
                binding.BUNDLE_MANIFEST_REL, binding.TIMESTAMP_REL,
                binding.PRESERVATION_REL, binding.RELEASE_ANCHOR_REL):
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


def test_the_published_records_stay_undecided():
    status, findings, fields, detail = binding.check(ROOT)
    assert findings == []
    assert status == "INDETERMINATE"
    assert fields["current_release_anchor_sha256"] != fields["witnessed_anchor_sha256"]
    assert fields["timestamped_object_sha256"] == fields["witnessed_anchor_sha256"]
    assert fields["preserved_anchor_sha256"] == fields["witnessed_anchor_sha256"]
    assert len(set(detail["witness_digests"].values())) == 1
    assert fields["anchor_binding_status"] == "INDETERMINATE"


def test_a_claim_that_old_proofs_bind_the_new_anchor_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record["binding_claim"]["kind"] = "HISTORICAL_PROOFS_BIND_CURRENT_RELEASE_ANCHOR"
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any("HISTORICAL_PROOFS_DO_NOT_BIND_THE_CURRENT_ANCHOR" in item
               for item in findings)


def test_a_witness_claim_contradicted_by_the_digests_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record["binding_claim"]["kind"] = "CURRENT_RELEASE_ANCHOR_WITNESSED"
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any("CURRENT_ANCHOR_WITNESS_CLAIM_CONTRADICTED" in item
               for item in findings)


def test_a_report_restating_the_release_digest_as_witnessed_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    current = record["binding_fields"]["current_release_anchor_sha256"]
    record["binding_fields"]["witnessed_anchor_sha256"] = current
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any(item.startswith("BINDING_FIELD_DOES_NOT_MATCH_THE_EVIDENCE")
               for item in findings)


def test_disagreeing_witnesses_are_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    stamp = _read(base, binding.TIMESTAMP_REL)
    stamp["imprint"] = "0" * 64
    _write(base, binding.TIMESTAMP_REL, stamp)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert "WITNESSES_COMMIT_TO_DIFFERENT_DIGESTS" in findings


def test_anchor_bytes_that_differ_from_the_witnesses_are_a_mismatch(tmp_path):
    other = tmp_path / "other-anchor.json"
    other.write_bytes(b"{}")
    status, findings, _fields, _detail = binding.check(ROOT, other)
    assert status == "MISMATCH"
    assert any("ANCHOR_BYTES_DIFFER_FROM_THE_WITNESSES" in item
               for item in findings)


def test_the_check_never_derives_the_witness_digest_from_the_release_anchor(tmp_path):
    base = _sandbox(tmp_path)
    release = _read(base, binding.RELEASE_ANCHOR_REL)
    release["anchor_sha256"] = "1" * 64
    _write(base, binding.RELEASE_ANCHOR_REL, release)
    status, findings, fields, _detail = binding.check(base)
    # The witness digest is read from the witness records and does not follow
    # the release anchor. The restated field now disagrees, which is caught,
    # but the witness digest itself stays the external anchor digest.
    assert "1" * 64 not in fields["witnessed_anchor_sha256"]
    assert any(item.startswith("BINDING_FIELD_DOES_NOT_MATCH_THE_EVIDENCE")
               for item in findings)


def test_an_unknown_claim_kind_is_rejected(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, binding.BINDING_REL)
    record["binding_claim"]["kind"] = "SELF_DECLARED_WITNESS"
    _write(base, binding.BINDING_REL, record)
    status, findings, _fields, _detail = binding.check(base)
    assert status == "MISMATCH"
    assert any(item.startswith("BINDING_CLAIM_KIND_UNKNOWN") for item in findings)
