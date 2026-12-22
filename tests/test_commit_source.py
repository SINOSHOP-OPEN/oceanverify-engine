"""OVC-11 round 28 (R28-01): two commit ROLES, not two different hashes.

The contract source and the release source are distinct roles. Round 27 forced
the two hashes to differ; round 28 removes that rule. A one-commit release that
carries both roles is legitimate when it is explicitly declared and confirmed
by the lock and by all three release records. Cross-attribution stays MISMATCH,
an unobtainable declaring record is INDETERMINATE, and an unsupported commit
format is BLOCKED.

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


def _make_equal_commit_sandbox(base: Path, commit: str) -> None:
    """Point both roles at one commit across the map, the lock and the records."""
    record = _read(base, cs.SOURCE_REL)
    record["contract_source_commit"]["commit"] = commit
    record["release_source_commit"]["commit"] = commit
    record["role_separation"]["same_commit_carries_both_roles"] = True
    _write(base, cs.SOURCE_REL, record)
    lock = _read(base, cs.CONTRACT_LOCK_REL)
    lock["canonical_commit"] = commit
    _write(base, cs.CONTRACT_LOCK_REL, lock)
    for rel, field in ((cs.RELEASE_MANIFEST_REL, "release_commit"),
                       (cs.SOURCE_TREE_REL, "source_commit"),
                       (cs.REPLAY_REL, "release_commit")):
        obj = _read(base, rel)
        obj[field] = commit
        _write(base, rel, obj)


def test_the_published_map_matches_at_record_layer_only():
    status, findings, fields = cs.check(ROOT)
    assert findings == []
    assert status == "MATCH"
    assert fields["contract_source_commit"] != fields["release_source_commit"]
    assert fields["commits_are_equal"] == "false"
    assert fields["commit_source_record_status"] == "MATCH"
    # R29-01: a record MATCH never raises object retrieval or role content.
    assert fields["commit_object_retrieval_status"] == "INDETERMINATE"
    assert fields["commit_role_content_status"] == "INDETERMINATE"


def test_equal_commit_record_match_does_not_verify_object_content(tmp_path):
    base = _sandbox(tmp_path)
    _make_equal_commit_sandbox(base, "a" * 40)
    status, findings, fields = cs.check(base)
    assert findings == []
    assert status == "MATCH"
    assert fields["commits_are_equal"] == "true"
    # The declaration is only a record-level claim. With no object fetch the
    # two object layers remain undecided, even though the roles are equal.
    assert fields["commit_source_record_status"] == "MATCH"
    assert fields["commit_object_retrieval_status"] == "INDETERMINATE"
    assert fields["commit_role_content_status"] == "INDETERMINATE"


def test_equal_commits_with_declared_dual_role_are_a_match(tmp_path):
    base = _sandbox(tmp_path)
    _make_equal_commit_sandbox(base, "a" * 40)
    status, findings, fields = cs.check(base)
    assert findings == []
    assert status == "MATCH"
    assert fields["commits_are_equal"] == "true"
    assert fields["commit_source_role_separation_status"] == "MATCH"


def test_equal_commits_without_dual_role_declaration_are_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    _make_equal_commit_sandbox(base, "a" * 40)
    record = _read(base, cs.SOURCE_REL)
    record["role_separation"]["same_commit_carries_both_roles"] = False
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "EQUAL_COMMITS_WITHOUT_DUAL_ROLE_DECLARATION" in findings


def test_dropping_role_separation_declaration_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["role_separation"]["the_two_fields_have_distinct_roles"] = False
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "ROLE_SEPARATION_NOT_DECLARED" in findings


def test_swapping_the_two_commits_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    c = record["contract_source_commit"]["commit"]
    r = record["release_source_commit"]["commit"]
    record["contract_source_commit"]["commit"] = r
    record["release_source_commit"]["commit"] = c
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "CONTRACT_SOURCE_DOES_NOT_MATCH_LOCK" in findings
    assert any(item.startswith("RELEASE_SOURCE_DOES_NOT_MATCH_RECORD")
               for item in findings)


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


def test_attributing_release_evidence_to_the_contract_source_is_a_mismatch(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["contract_source_commit"]["proves"] = "which release package was built"
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "MISMATCH"
    assert "RELEASE_EVIDENCE_ATTRIBUTED_TO_CONTRACT_SOURCE" in findings


def test_an_unsupported_commit_format_is_blocked(tmp_path):
    base = _sandbox(tmp_path)
    record = _read(base, cs.SOURCE_REL)
    record["release_source_commit"]["commit"] = "not-a-commit"
    _write(base, cs.SOURCE_REL, record)
    status, findings, _ = cs.check(base)
    assert status == "BLOCKED"
    assert "COMMIT_FORMAT_UNSUPPORTED:release_source_commit" in findings
