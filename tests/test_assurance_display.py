"""OVC-11 round 25: show what was completed beside what remains undecided.

An overall INDETERMINATE must not be read as a failed implementation. The six
assurance questions are displayed separately from the four-state total verdict,
and the log verification layer names the checks inside it. Nothing here changes
the total verdict or the fields that are never judged.

The bundle is synthetic and is built here from the same helper that the other
bundle tests use. The anchor bytes are supplied from outside the bundle, so the
test runs in a fresh checkout without any file that only exists locally.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verify"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import anchor_bundle  # noqa: E402
import test_anchor_bundle as synthetic  # noqa: E402
import verify_preservation_mirrors as preservation  # noqa: E402

RECORD = ROOT / "reports" / "release" / "preservation-mirrors.json"
PUBLICATION = ROOT / "reports/release/anchor-publication.json"

ASSURANCE = ("PUBLICATION_IMPLEMENTATION_STATUS", "OBSERVED_CHECKPOINT_CONSISTENCY",
             "GLOBAL_LOG_CONSISTENCY", "PRESERVATION_COMPLETENESS",
             "INDEPENDENT_ADOPTION", "OVERALL_ASSURANCE_STATUS")


@pytest.fixture
def report(tmp_path: Path) -> dict:
    bundle = tmp_path / "bundle"
    synthetic._build_bundle(bundle)
    anchor = tmp_path / "anchor.json"
    anchor.write_bytes(synthetic.ANCHOR_TEXT)
    return anchor_bundle.verify(bundle, anchor, None)


def test_the_six_assurance_questions_are_named_and_not_compressed(report):
    assurance = report["assurance"]
    assert set(assurance) == set(ASSURANCE)
    assert assurance["PUBLICATION_IMPLEMENTATION_STATUS"] == report["status"]
    assert assurance["GLOBAL_LOG_CONSISTENCY"] == "INDETERMINATE"
    for name in ("PRESERVATION_COMPLETENESS", "INDEPENDENT_ADOPTION",
                 "OVERALL_ASSURANCE_STATUS"):
        assert assurance[name] == "INDETERMINATE"
    assert "does not mean that the completed software failed" in report["assurance_note"]


def test_the_four_state_total_and_the_unjudged_fields_do_not_move(report):
    assert report["status"] in ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert report["trust_verification_status"] == "NOT_JUDGED"
    assert report["publisher_trust"] == "NOT_JUDGED"
    assert report["review_status"] == "NOT_REVIEWED"


def test_the_log_layer_names_its_four_sub_checks(report):
    sub = report["log_verification_substatus"]
    assert set(sub) == {"checkpoint_signature_status", "inclusion_proof_status",
                        "historical_consistency_status", "global_log_view_status"}
    assert sub["checkpoint_signature_status"] == "MATCH"
    assert sub["inclusion_proof_status"] == "MATCH"
    assert sub["global_log_view_status"] == "INDETERMINATE"
    assert report["dimensions"]["global_log_consistency"] == "INDETERMINATE"


def test_a_completeness_claim_needs_every_acceptance(tmp_path: Path):
    status, findings, states = preservation.check(RECORD, PUBLICATION)
    assert status == "INDETERMINATE"
    assert states["MIRROR_A_DIGEST"] == "MATCH"
    assert states["MIRROR_B_DIGEST"] == "INDETERMINATE"

    record = json.loads(RECORD.read_text(encoding="utf-8"))
    record["preservation_completeness"] = "MATCH"
    path = tmp_path / "preservation.json"
    path.write_bytes((json.dumps(record, indent=2) + "\n").encode("utf-8"))
    status, findings, states = preservation.check(path, PUBLICATION)
    assert status == "MISMATCH"
    assert "PRESERVATION_COMPLETENESS_CLAIMED_WITHOUT_ALL_ACCEPTANCES" in findings


def test_the_monitoring_tool_prints_the_six_assurance_lines():
    result = subprocess.run(
        [sys.executable, "tools/verify_transparency_monitoring.py"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    assert result.returncode == 0
    for name in ASSURANCE:
        assert ("ASSURANCE %-38s" % name) in result.stdout, name
