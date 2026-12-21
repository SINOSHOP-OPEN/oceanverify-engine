"""OVC-11 round 25: show what was completed beside what remains undecided.

An overall INDETERMINATE must not be read as a failed implementation. The six
assurance questions are displayed separately from the four-state total verdict,
and the log verification layer names the checks inside it. Nothing here changes
the total verdict or the fields that are never judged.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verify"))
sys.path.insert(0, str(ROOT / "tools"))
import anchor_bundle  # noqa: E402
import verify_preservation_mirrors as preservation  # noqa: E402

BUNDLE = ROOT / "reports" / "release" / "anchor-publication"
ANCHOR = ROOT.parent / "_anchor_bytes.txt"
TRUST_ROOTS = ROOT / "reports" / "release" / "trust-roots.json"
RECORD = ROOT / "reports" / "release" / "preservation-mirrors.json"

ASSURANCE = ("PUBLICATION_IMPLEMENTATION_STATUS", "OBSERVED_CHECKPOINT_CONSISTENCY",
             "GLOBAL_LOG_CONSISTENCY", "PRESERVATION_COMPLETENESS",
             "INDEPENDENT_ADOPTION", "OVERALL_ASSURANCE_STATUS")


def _report() -> dict:
    return anchor_bundle.verify(BUNDLE, ANCHOR, TRUST_ROOTS)


def test_the_six_assurance_questions_are_named_and_not_compressed():
    report = _report()
    assert report["status"] == "MATCH"
    assurance = report["assurance"]
    assert set(assurance) == set(ASSURANCE)
    assert assurance["PUBLICATION_IMPLEMENTATION_STATUS"] == "MATCH"
    assert assurance["OBSERVED_CHECKPOINT_CONSISTENCY"] == "MATCH"
    for name in ("GLOBAL_LOG_CONSISTENCY", "PRESERVATION_COMPLETENESS",
                 "INDEPENDENT_ADOPTION", "OVERALL_ASSURANCE_STATUS"):
        assert assurance[name] == "INDETERMINATE"
    assert "does not mean that the completed software failed" in report["assurance_note"]


def test_the_four_state_total_and_the_unjudged_fields_do_not_move():
    report = _report()
    assert report["status"] in ("MATCH", "MISMATCH", "INDETERMINATE", "BLOCKED")
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert report["trust_verification_status"] == "NOT_JUDGED"
    assert report["publisher_trust"] == "NOT_JUDGED"
    assert report["review_status"] == "NOT_REVIEWED"


def test_the_log_layer_names_its_four_sub_checks():
    report = _report()
    sub = report["log_verification_substatus"]
    assert set(sub) == {"checkpoint_signature_status", "inclusion_proof_status",
                        "historical_consistency_status", "global_log_view_status"}
    assert sub["checkpoint_signature_status"] == "MATCH"
    assert sub["inclusion_proof_status"] == "MATCH"
    assert sub["historical_consistency_status"] == "MATCH"
    assert sub["global_log_view_status"] == "INDETERMINATE"
    assert report["dimensions"]["global_log_consistency"] == "INDETERMINATE"


def test_a_completeness_claim_needs_every_acceptance(tmp_path: Path):
    status, findings, states = preservation.check(RECORD, ROOT / "reports/release/anchor-publication.json")
    assert status == "INDETERMINATE"
    assert states["MIRROR_A_DIGEST"] == "MATCH"
    assert states["MIRROR_B_DIGEST"] == "INDETERMINATE"

    record = json.loads(RECORD.read_text(encoding="utf-8"))
    record["preservation_completeness"] = "MATCH"
    path = tmp_path / "preservation.json"
    path.write_bytes((json.dumps(record, indent=2) + "\n").encode("utf-8"))
    status, findings, states = preservation.check(
        path, ROOT / "reports/release/anchor-publication.json")
    assert status == "MISMATCH"
    assert "PRESERVATION_COMPLETENESS_CLAIMED_WITHOUT_ALL_ACCEPTANCES" in findings


def test_the_monitoring_tool_prints_the_six_assurance_lines():
    result = subprocess.run(
        [sys.executable, "tools/verify_transparency_monitoring.py"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    assert result.returncode == 0
    for name in ASSURANCE:
        assert ("ASSURANCE %-38s" % name) in result.stdout, name
