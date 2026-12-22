"""OVC-11 round 27 (R27-02): contract source and release source stay distinct.

The commit that holds the rule contract and the commit the release package was
built from are different objects. The map must restate the commit fields in the
records that declare them, must not merge the two sources, and must not
attribute release evidence to the contract source. No algorithm is added.

Only the Python standard library is used. No network, no credentials.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import verify_commit_source as cs  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _sandbox(tmp_path: Path) -> Path:
    base = tmp_path / "repo"
    rels = [cs.SOURCE_REL, cs.CONTRACT_LOCK_REL, cs.RELEASE_MANIFEST_REL,
            cs.SOURCE_TREE_REL, cs.REPLAY_REL]
    for rel in rels:
        dest = base / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    return base


def _write(base: Path, rel: str, obj: dict) -> None:
    (base / rel).write_bytes(
        (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def _read(base: Path, rel: str) -> dict:
    return json.loads((base / rel).read_text(encoding="utf-8"))


def test_the_published_map_matches_and_is_distinct():
    status, findings, fields = cs.check(ROOT)
    assert findings == []
    assert status == "MATCH"
    assert fields["contract_source_commit"] != fields["release_source_commit"]


def test_a_contract_source_that_disagrees_with_the_lock_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["contract_source_commit"]["commit"] = "1" * 40
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "CONTRACT_SOURCE_DOES_NOT_MATCH_LOCK" in findings


def test_a_changed_release_source_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    tree = _read(base, cs.SOURCE_TREE_REL)
    tree["source_commit"] = "2" * 40
    _write(base, cs.SOURCE_TREE_REL, tree)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert any(item.startswith("RELEASE_SOURCE_DOES_NOT_MATCH_RECORD")
               for item in findings)


def test_disagreeing_release_records_are_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    replay = _read(base, cs.REPLAY_REL)
    replay["release_commit"] = "3" * 40
    # Keep the map consistent with the changed replay so the only defect is
    # the disagreement between the release records themselves.
    record = _read(base, cs.SOURCE_REL)
    record["release_source_commit"]["commit"] = "3" * 40
    _write(base, cs.REPLAY_REL, replay)
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "RELEASE_SOURCE_RECORDS_DISAGREE" in findings


def test_dropping_distinctness_declaration_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["distinctness"]["the_two_fields_are_different"] = False
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "DISTINCTNESS_NOT_DECLARED" in findings


def test_attributing_release_evidence_to_the_contract_source_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["contract_source_commit"]["proves"] = "which release package was built"
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "RELEASE_EVIDENCE_ATTRIBUTED_TO_CONTRACT_SOURCE" in findings


def test_a_non_sha256_commit_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["release_source_commit"]["commit"] = "not-a-commit"
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "COMMIT_NOT_A_FULL_SHA256:release_source_commit" in findings
