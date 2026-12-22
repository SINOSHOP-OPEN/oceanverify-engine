"""OVC-11 round 31 (R31-01): generation-run keeps two commit roles separate.

The commit-role confusion resolved in rounds 28/29 must not reappear in the
generation record. Also checks the time constraints and the record-layer
boundary: a MATCH here never proves a physical single writer.

Only the Python standard library is used. No network, no credentials. Tests
work on their own temporary trees and never write shared published files.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import record_generation_run as gr  # noqa: E402

RUN_REL = "reports/generation/generation-run.json"
C = "553ab082f2e5cf3e5f79d62040278c3436b6f7eb"
R = "eea8846afc0b09b749a1d93a808eece26e7f1845"


def _sandbox(tmp_path: Path) -> Path:
    manifest = tmp_path / gr.MANIFEST_REL
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_bytes(b"sample publication manifest bytes\n")
    return tmp_path


def test_published_record_has_two_named_commit_fields():
    rec = json.loads((ROOT / RUN_REL).read_bytes().decode("utf-8"))
    assert rec["schema"] == "OV-GENERATION-RUN-2"
    assert gr.SHA1.match(rec["contract_source_commit"])
    assert gr.SHA1.match(rec["release_source_commit"])
    assert "source_commit" not in rec and "source_commit_role" not in rec
    assert rec["concurrency_observation"] == "NOT_OBSERVED"
    assert "RFC 3161" in rec["time_record_nature"]
    assert rec["verification_status"] in gr.STATES


def test_equal_commits_do_not_collapse_the_two_roles(tmp_path):
    base = _sandbox(tmp_path)
    rec = gr.begin("run-equal", C, C, base=base)
    assert rec["contract_source_commit"] == rec["release_source_commit"] == C
    assert "commit_role_note" in rec
    # The in-progress record is legitimately incomplete until finish().
    status, findings = gr.evaluate(base, rec=rec)
    assert status == "MISMATCH"
    assert "GENERATION_RUN_INCOMPLETE" in findings
    assert not any("BAD_COMMIT" in f or "LEGACY" in f for f in findings)


def test_legacy_single_commit_fields_are_rejected(tmp_path):
    base = _sandbox(tmp_path)
    rec = gr.begin("run-legacy", C, R, base=base)
    rec["source_commit"] = C
    status, findings = gr.evaluate(base, rec=rec)
    assert status == "MISMATCH"
    assert "GENERATION_RUN_LEGACY_SINGLE_COMMIT_FIELDS" in findings


def test_completed_before_started_is_rejected(tmp_path):
    base = _sandbox(tmp_path)
    rec = gr.begin("run-time", C, R, base=base)
    rec["generation_completed_at"] = "2020-01-01T00:00:00Z"
    rec["output_manifest_sha256"] = gr._sha(gr.MANIFEST_REL, base)
    status, findings = gr.evaluate(base, rec=rec)
    assert "GENERATION_RUN_TIME_ORDER_INVALID" in findings


def test_stale_output_digest_is_rejected(tmp_path):
    base = _sandbox(tmp_path)
    rec = gr.begin("run-stale", C, R, base=base)
    rec["generation_completed_at"] = gr._now()
    rec["output_manifest_sha256"] = "0" * 64
    status, findings = gr.evaluate(base, rec=rec)
    assert "GENERATION_RUN_OUTPUT_DIGEST_STALE" in findings


def test_match_never_claims_a_verified_single_writer():
    rec = json.loads((ROOT / RUN_REL).read_bytes().decode("utf-8"))
    assert "does not prove physical single writer" in rec["boundary"]
    assert rec["concurrency_observation"] == "NOT_OBSERVED"
    assert "engineering validity" in rec["boundary"]
