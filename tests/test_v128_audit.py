"""V1.2.8 independent audit and evidence-assurance negative tests (synthetic only)."""
import copy
import json
import shutil
from pathlib import Path

import pytest

from oceanverify.audit import (
    AUDIT_FAIL,
    AUDIT_PASS,
    NOT_AVAILABLE,
    audit_evidence_chain,
    check_r6_01_terminology,
    check_r6_04_remote_replay,
    check_r6_05_capability_consistency,
    run_public_audit,
)
from oceanverify.cli import ENVELOPE_FIELDS, dispatch
from oceanverify.dashboard import (
    NOT_AVAILABLE as DASH_NOT_AVAILABLE,
    build_dashboard_record,
    describe_dashboard_source,
    validate_dashboard_record,
)
from oceanverify.integration import sign_replay_record
from oceanverify.manifest import create_evidence_manifest
from oceanverify.replay import (
    calculate_digest,
    canonicalize,
    compare_exact,
    create_replay_record,
    execute_replay,
)
from oceanverify.signatures import HmacSha256Provider

ROOT = Path(__file__).resolve().parents[1]
ENV = {"runtime": "python-test", "platform": "test-os"}
KEY = b"v128-audit-fixture-key"
KEY_ID = "k-audit"
IDENTITY = "ENG-AUDIT"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


class _Adapter:
    def execute(self, inputs):
        return {"total": sum(inputs["steps"]), "label": "ok"}


def _record():
    inputs = {"case_id": "audit-case", "steps": [1, 2, 3]}
    expected = {"total": 6, "label": "ok"}
    package = {
        "schema_version": "1.0",
        "package_id": "PKG-AUDIT-01",
        "project_id": "OV-AUDIT",
        "source_commit": "a"*40,
        "engine_version": VERSION,
        "inputs": inputs,
        "input_digest": calculate_digest(canonicalize(inputs)),
        "expected_outputs": expected,
        "expected_output_digest": calculate_digest(canonicalize(expected)),
        "verification_scope": "PUBLIC_METHOD_REPLAY",
    }
    result = execute_replay(_Adapter(), package, ENV)
    comparison = compare_exact(package["expected_outputs"], result["outputs"])
    return create_replay_record(package, result, comparison)


def _bundle():
    provider = HmacSha256Provider({KEY_ID: KEY})
    return sign_replay_record(_record(), provider=provider, identity=IDENTITY, key_id=KEY_ID)


def _manifest(engine_version=None, source_commit=None, include_ove13=True):
    bundle = _bundle()
    entries = []
    if include_ove13:
        entries.append({
            "module_id": "OVE-13",
            "record_id": "R-13",
            "record_digest": bundle["replay_record_digest"],
            "source_commit": source_commit or "a"*40,
            "review_status": "NOT_REVIEWED",
        })
    entries.append({
        "module_id": "OVE-17",
        "record_id": "R-17",
        "record_digest": "b" * 64,
        "source_commit": "a"*40,
        "review_status": "NOT_REVIEWED",
    })
    return create_evidence_manifest(engine_version or VERSION, entries, source_commit=source_commit or "a"*40)


def _copy_tree(tmp_path):
    target = tmp_path / "repo"
    ignore = shutil.ignore_patterns("__pycache__", ".pytest_cache", ".git", "build")
    for name in ("oceanverify", "standards", "tests", "registry", "schemas", "examples"):
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, target / name, ignore=ignore)
    for name in ("VERSION", "pyproject.toml", "README.md", "gate_public.py", "verify_version.py", "LICENSE"):
        if (ROOT / name).is_file():
            shutil.copy2(ROOT / name, target / name)
    wf = ROOT / ".github" / "workflows" / "remote-replay.yml"
    (target / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    shutil.copy2(wf, target / ".github" / "workflows" / "remote-replay.yml")
    return target


def test_chain_audit_complete_and_never_pass():
    bundle = _bundle()
    report = audit_evidence_chain(bundle, _manifest(), public_key=KEY)
    assert report["chain_status"] == "CHAIN_COMPLETE"
    assert report["links"]["replay_record_digest_bound"] is True
    assert report["links"]["envelope_payload_digest_bound"] is True
    assert report["links"]["manifest_entry_bound"] is True
    assert report["links"]["manifest_engine_version_match"] is True
    assert report["links"]["manifest_source_commit_match"] is True
    assert report["links"]["signature_status"] == "MAC_VERIFIED"
    assert report["trust_status"] == "SIGNATURE_VALID"
    assert report["evidence_trust_display"] == "SOFTWARE_EVIDENCE_ONLY"
    assert report["replay_match_produces_pass"] is False
    assert report["review_status"] == "NOT_REVIEWED"
    assert "outcome" not in report


def test_chain_audit_requires_public_key():
    report = audit_evidence_chain(_bundle(), _manifest())
    assert report["chain_status"] == "CHAIN_INCOMPLETE"
    assert report["links"]["signature_status"] == NOT_AVAILABLE
    assert report["trust_status"] == NOT_AVAILABLE
    assert "SIGNATURE_NOT_VERIFIED:NO_PUBLIC_KEY" in report["findings"]


def test_chain_audit_detects_modified_replay_record():
    bundle = _bundle()
    bundle["replay_record"]["comparison"] = "MISMATCH"
    report = audit_evidence_chain(bundle, _manifest(), public_key=KEY)
    assert report["chain_status"] == "CHAIN_MISMATCH"
    assert report["links"]["replay_record_digest_bound"] is False
    assert "REPLAY_RECORD_MODIFIED" in report["findings"]
    assert report["trust_status"] == "WITHHELD"
    assert report["evidence_trust_display"] == "NOT_TRUSTED"


def test_chain_audit_withholds_on_invalid_signature():
    bundle = _bundle()
    report = audit_evidence_chain(bundle, _manifest(), public_key=b"wrong-public-key")
    assert report["chain_status"] == "CHAIN_INCOMPLETE"
    assert report["links"]["signature_status"] == "NOT_VERIFIED"
    assert report["trust_status"] == "WITHHELD"
    assert report["evidence_trust_display"] == "NOT_TRUSTED"


def test_chain_audit_detects_cross_version_links():
    bundle = _bundle()
    mixed_version = audit_evidence_chain(
        bundle, _manifest(engine_version="1.2.7"), public_key=KEY)
    assert mixed_version["chain_status"] == "CHAIN_INCOMPLETE"
    assert mixed_version["links"]["manifest_engine_version_match"] is False
    assert "CROSS_VERSION_LINK:engine_version" in mixed_version["findings"]

    mixed_commit = audit_evidence_chain(
        bundle, _manifest(source_commit="f"*40), public_key=KEY)
    assert mixed_commit["chain_status"] == "CHAIN_INCOMPLETE"
    assert mixed_commit["links"]["manifest_source_commit_match"] is False
    assert "CROSS_VERSION_LINK:source_commit" in mixed_commit["findings"]


def test_chain_audit_missing_manifest_entry_or_invalid_inputs():
    report = audit_evidence_chain(_bundle(), _manifest(include_ove13=False), public_key=KEY)
    assert report["chain_status"] == "CHAIN_INCOMPLETE"
    assert report["links"]["manifest_entry_bound"] is False
    assert "MISSING_MANIFEST_ENTRY:OVE-13" in report["findings"]

    bad_bundle = audit_evidence_chain({"bundle_type": "SIGNED_REPLAY_RECORD"},
                                      _manifest(), public_key=KEY)
    assert bad_bundle["chain_status"] == "CHAIN_MISMATCH"
    assert bad_bundle["findings"][0].startswith("BUNDLE_INVALID:")

    bad_manifest = audit_evidence_chain(_bundle(), {"schema_version": "1.0"}, public_key=KEY)
    assert bad_manifest["chain_status"] == "CHAIN_MISMATCH"
    assert bad_manifest["findings"][0].startswith("MANIFEST_INVALID:")


def test_terminology_check_passes_on_repo_and_flags_misleading_text(tmp_path):
    ok = check_r6_01_terminology(ROOT)
    assert ok["status"] == AUDIT_PASS
    assert ok["evidence"]["hmac_provider_kind"] == "SYMMETRIC_MAC"
    assert ok["evidence"]["misleading_claims"] == []

    repo = _copy_tree(tmp_path)
    claim = repo / "standards" / "synthetic-claim.md"
    claim.write_text("HMAC-SHA256 is a digital signature for public verification.\n", encoding="utf-8")
    bad = check_r6_01_terminology(repo)
    assert bad["status"] == AUDIT_FAIL
    assert "standards/synthetic-claim.md:1" in bad["evidence"]["misleading_claims"]

    claim.write_text("HMAC-SHA256 is not a digital signature.\n", encoding="utf-8")
    assert check_r6_01_terminology(repo)["status"] == AUDIT_PASS

    (repo / "oceanverify" / "signatures" / "providers.py").unlink()
    unavailable = check_r6_01_terminology(repo)
    assert unavailable["status"] == NOT_AVAILABLE


def test_remote_replay_provenance_check_mutations(tmp_path):
    ok = check_r6_04_remote_replay(ROOT)
    assert ok["status"] == AUDIT_PASS
    assert all(ok["evidence"]["checks"].values())
    assert "actions/checkout" not in (ROOT / ".github/workflows/remote-replay.yml").read_text(encoding="utf-8")

    repo = _copy_tree(tmp_path)
    wf = repo / ".github" / "workflows" / "remote-replay.yml"
    text = wf.read_text(encoding="utf-8")
    wf.write_text(text + "      - uses: actions/cache@v4\n", encoding="utf-8")
    cached = check_r6_04_remote_replay(repo)
    assert cached["status"] == AUDIT_FAIL
    assert cached["evidence"]["checks"]["no_actions_cache"] is False

    wf.write_text(text.replace("working-directory: remote", "working-directory: ."), encoding="utf-8")
    outside = check_r6_04_remote_replay(repo)
    assert outside["status"] == AUDIT_FAIL
    assert outside["evidence"]["checks"]["runs_inside_extracted_tree"] is False

    wf.unlink()
    assert check_r6_04_remote_replay(repo)["status"] == NOT_AVAILABLE


def test_capability_and_version_consistency(tmp_path):
    ok = check_r6_05_capability_consistency(ROOT)
    assert ok["status"] == AUDIT_PASS
    assert ok["evidence"]["version"] == VERSION
    assert len(ok["evidence"]["capability_rows"]) == 6

    repo = _copy_tree(tmp_path)
    reg_path = repo / "registry" / "capabilities.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    reg["capabilities"][0]["source_path"] = "oceanverify/absent_module"
    reg_path.write_text(json.dumps(reg, indent=2), encoding="utf-8")
    bad = check_r6_05_capability_consistency(repo)
    assert bad["status"] == AUDIT_FAIL
    assert bad["evidence"]["capability_rows"][0]["source_exists"] is False

    (repo / "VERSION").unlink()
    assert check_r6_05_capability_consistency(repo)["status"] == NOT_AVAILABLE


def test_public_audit_full_repo_and_missing_root(tmp_path):
    report = run_public_audit(ROOT)
    assert report["summary"] == {"total": 5, "passed": 5, "failed": 0, "not_available": 0}
    assert [c["check_id"] for c in report["checks"]] == ["R6-01", "R6-02", "R6-03", "R6-04", "R6-05"]
    assert all(c["status"] == AUDIT_PASS for c in report["checks"])
    assert report["ok"] is True
    assert report["review_status"] == "NOT_REVIEWED"
    assert "not an engineering PASS" in report["boundary_statement"]
    assert "outcome" not in report

    missing = run_public_audit(tmp_path / "absent")
    assert missing["summary"]["not_available"] == 5
    assert missing["ok"] is False
    assert all(c["status"] == NOT_AVAILABLE for c in missing["checks"])


def test_cli_envelope_matrix_and_audit_exit_codes(tmp_path, capsys):
    env, code = dispatch(["audit", "--root", str(ROOT)])
    assert code == 0 and env["ok"] is True
    assert set(env) == set(ENVELOPE_FIELDS)
    assert env["command"] == "audit" and env["exit_code"] == 0
    assert env["result"]["summary"]["passed"] == 5

    env, code = dispatch(["audit", "--root", str(tmp_path / "absent")])
    assert code == 3 and env["ok"] is False
    assert env["error_class"] == "AUDIT_INCOMPLETE"
    assert env["missing"] == ["R6-01", "R6-02", "R6-03", "R6-04", "R6-05"]

    repo = _copy_tree(tmp_path)
    reg_path = repo / "registry" / "capabilities.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    reg["capabilities"][0]["source_path"] = "oceanverify/absent_module"
    reg_path.write_text(json.dumps(reg, indent=2), encoding="utf-8")
    env, code = dispatch(["audit", "--root", str(repo)])
    assert code == 1 and env["ok"] is False
    assert env["error_class"] == "AUDIT_FAILED"
    assert "R6-05" in env["error_detail"]

    env, code = dispatch(["replay"])
    assert code == 2 and env["error_class"] == "USAGE_ERROR"
    assert set(env) == set(ENVELOPE_FIELDS)

    env, code = dispatch(["no-such-command"])
    assert code == 2 and env["error_class"] == "USAGE_ERROR"

    env, code = dispatch(["uncertainty", "--record", str(tmp_path / "absent.json")])
    assert code == 2 and env["error_class"] == "INPUT_UNAVAILABLE"
    # V1.2.9 sanitizes local paths in the public envelope; presence is checked
    # by count and redaction, not by echoing the absolute path.
    assert len(env["missing"]) == 1
    assert env["missing"][0] == "<redacted-path>"

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    env, code = dispatch(["dashboard-validate", "--readings", str(bad_json)])
    assert code == 2 and env["error_class"] == "INPUT_UNAVAILABLE"
    assert env["result"] is None


def test_cli_audit_output_file_and_stdout_envelope(tmp_path, capsys):
    from oceanverify.cli import main
    target = tmp_path / "audit-report.json"
    code = main(["audit", "--root", str(ROOT), "--output", str(target)])
    assert code == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["ok"] is True
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["summary"]["passed"] == 5
    assert written == envelope["result"]


def test_dashboard_source_snapshot_and_private_field_rejection():
    record = build_dashboard_record({
        "VERSION": VERSION,
        "source_commit": "a"*40,
        "checked_at": "2026-12-20T00:00:00+08:00",
        "ci_status": "success",
        "private_model": {"weights": [1, 2]},
        "raw_log_path": "/var/log/internal.log",
    })
    validate_dashboard_record(record)
    assert record["ci_status"] == "success"
    assert "private_model" not in record and "raw_log_path" not in record
    source = describe_dashboard_source(record)
    assert source["freshness_status"] == "DECLARED_SNAPSHOT_ONLY"
    assert source["freshness_verified_against_live_repo"] is False
    assert source["unreviewed_logs_displayed"] is False

    partial = build_dashboard_record({"VERSION": VERSION, "source_commit": "a"*40})
    assert partial["checked_at"] == DASH_NOT_AVAILABLE
    assert describe_dashboard_source(partial)["freshness_status"] == DASH_NOT_AVAILABLE

    leaked = dict(record)
    leaked["raw_logs"] = "unreviewed"
    from oceanverify.dashboard import DashboardContractError
    with pytest.raises(DashboardContractError):
        validate_dashboard_record(leaked)


def test_boundary_declarations_in_reports():
    from oceanverify.convergence import (classify_convergence, compare_levels,
                                         create_convergence_report)
    from oceanverify.cross_validation import (classify_agreement, compare_models,
                                              create_cross_validation_report)
    from oceanverify.uncertainty import analyze_uncertainty, create_uncertainty_report

    unc_record = {
        "analysis_id": "UA-AUDIT", "schema_version": "1.0",
        "source_reference": "PUBLIC-REF-01", "method_id": "INTERVAL_ANALYSIS",
        "assumptions": ["synthetic fixture"],
        "input_reference": "PUBLIC-IN-01", "output_reference": "PUBLIC-OUT-01",
        "correlation_policy": {"mode": "NOT_DECLARED", "statement": "fixture"},
        "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
    }
    unc_result = analyze_uncertainty(None, unc_record)
    assert unc_result["analysis_status"] == "NOT_EVALUATED"
    unc_report = create_uncertainty_report(unc_result)
    assert any("does not quantify real engineering uncertainty" in x for x in unc_report["disclaimer"])

    conv_record = {
        "study_id": "CV-AUDIT", "schema_version": "1.0",
        "discretization_axis": "fixture-axis",
        "level_references": ["L1", "L2", "L3"],
        "observable_ids": ["obs-a"],
        "comparison_method": "OBSERVABLE_DIFFERENCE_RATIO",
        "acceptance_rule_reference": "RULE-01",
        "source_revision": "a"*40,
        "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
    }
    policy = {"policy_version": "1.0", "method": "OBSERVABLE_DIFFERENCE_RATIO",
              "max_difference_ratio": 0.5}
    levels = [
        {"observable_id": "obs-a", "level_id": "L1", "value": 1.0},
        {"observable_id": "obs-a", "level_id": "L2", "value": 1.2},
        {"observable_id": "obs-a", "level_id": "L3", "value": 1.3},
    ]
    comparison = compare_levels(levels, policy)
    conv_report = create_convergence_report(conv_record, comparison, classify_convergence(comparison))
    assert any("model physical correctness" in x for x in conv_report["disclaimer"])

    pair_record = {
        "comparison_id": "XV-AUDIT", "schema_version": "1.0",
        "model_a_reference": "MODEL-A", "model_b_reference": "MODEL-B",
        "input_digest": "a" * 64,
        "output_digests": {"MODEL-A": "a" * 64, "MODEL-B": "a" * 64},
        "comparison_policy": {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"},
        "independence_declaration": {"status": "SHARED_INPUTS_DISCLOSED", "basis": "fixture",
                                     "shared_data_sources": ["public-dataset-x"],
                                     "shared_assumptions": []},
        "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
    }
    model_a = {"model_reference": "MODEL-A", "model_version": "v1", "output_digest": "a" * 64}
    model_b = {"model_reference": "MODEL-B", "model_version": "v1", "output_digest": "a" * 64}
    pair_cmp = compare_models(model_a, model_b, pair_record["comparison_policy"])
    pair_report = create_cross_validation_report(pair_record, pair_cmp, classify_agreement(pair_cmp))
    assert any("must not be described as independent" in x for x in pair_report["disclaimer"])
    assert pair_report["classification"]["agreement_does_not_establish_correctness"] is True
