"""V1.2.7 integration, CLI, manifest and cross-module negative tests."""
import base64
import copy
import json
import sys

import pytest

from oceanverify.cli import main as cli_main
from oceanverify.dashboard import NOT_AVAILABLE, build_dashboard_record, validate_dashboard_record
from oceanverify.integration import (
    IntegrationError,
    sign_replay_record,
    summarize_replay_outcome,
    verify_signed_replay_bundle,
)
from oceanverify.manifest import ManifestError, create_evidence_manifest, validate_evidence_manifest
from oceanverify.replay import (
    calculate_digest,
    canonicalize,
    compare_exact,
    create_replay_record,
    execute_replay,
)
from oceanverify.signatures import HmacSha256Provider, create_envelope

ENV = {"runtime": "python-test", "platform": "test-os"}
KEY = b"unit-test-shared-key-material"
KEY_HEX = KEY.hex()
IDENTITY = "ENG-ALICE"
KEY_ID = "k-demo"


def _package():
    inputs = {"case_id": "demo-case-01", "steps": [1, 2, 3]}
    expected = {"total": 6, "label": "ok"}
    return {
        "schema_version": "1.0",
        "package_id": "PKG-DEMO-01",
        "project_id": "OV-DEMO",
        "source_commit": "a"*40,
        "engine_version": "1.2.8",
        "inputs": inputs,
        "input_digest": calculate_digest(canonicalize(inputs)),
        "expected_outputs": expected,
        "expected_output_digest": calculate_digest(canonicalize(expected)),
        "verification_scope": "PUBLIC_METHOD_REPLAY",
    }


class _Adapter:
    def execute(self, inputs):
        return {"total": sum(inputs["steps"]), "label": "ok"}


def _record():
    package = _package()
    result = execute_replay(_Adapter(), package, ENV)
    comparison = compare_exact(package["expected_outputs"], result["outputs"])
    return create_replay_record(package, result, comparison)


def _policy(**overrides):
    policy = {
        "policy_version": "1.0",
        "allowed_schemes": ["HMAC-SHA256"],
        "trusted_identities": {IDENTITY: {"key_id": KEY_ID, "revoked": False}},
        "revoked_identities": [],
        "revoked_key_ids": [],
        "require_asymmetric": False,
    }
    policy.update(overrides)
    return policy


def _bundle():
    provider = HmacSha256Provider({KEY_ID: KEY})
    return sign_replay_record(_record(), provider=provider, identity=IDENTITY, key_id=KEY_ID)


def test_signed_bundle_valid_never_produces_pass():
    bundle = _bundle()
    result = verify_signed_replay_bundle(bundle, KEY, trust_policy=_policy())
    assert result["bundle_status"] == "SIGNED_REPLAY_VERIFIED"
    assert result["trust_status"] == "SIGNATURE_VALID"
    assert result["evidence_trust_display"] == "SOFTWARE_EVIDENCE_ONLY"
    assert result["replay_outcome"] == "REPLAY_MATCH"
    assert result["replay_match_produces_pass"] is False
    assert result["review_status"] == "NOT_REVIEWED"
    assert "PASS" not in result["replay_outcome"]
    assert summarize_replay_outcome(_record()) == "REPLAY_MATCH"


def test_signed_bundle_withholds_trust_on_bad_signature():
    bundle = _bundle()
    wrong_key = verify_signed_replay_bundle(bundle, b"other-key")
    assert wrong_key["bundle_status"] == "SIGNATURE_NOT_VALID"
    assert wrong_key["trust_status"] == "WITHHELD"
    assert wrong_key["evidence_trust_display"] == "NOT_TRUSTED"
    assert wrong_key["reason"] == "SIGNATURE_MISMATCH"

    revoked_policy = _policy()
    revoked_policy["trusted_identities"][IDENTITY]["revoked"] = True
    revoked = verify_signed_replay_bundle(bundle, KEY, trust_policy=revoked_policy)
    assert revoked["bundle_status"] == "SIGNATURE_NOT_VALID"
    assert revoked["trust_status"] == "WITHHELD"
    assert revoked["evidence_trust_display"] == "NOT_TRUSTED"
    assert revoked["reason"] == "REVOKED_KEY"


def test_signed_bundle_detects_modified_replay_record():
    bundle = _bundle()
    tampered = copy.deepcopy(bundle)
    tampered["replay_record"]["comparison"] = "MISMATCH"
    result = verify_signed_replay_bundle(tampered, KEY)
    assert result["bundle_status"] == "RECORD_DIGEST_MISMATCH"
    assert result["trust_status"] == "WITHHELD"
    assert result["evidence_trust_display"] == "NOT_TRUSTED"
    assert result["reason"] == "REPLAY_RECORD_MODIFIED"

    rehashed = copy.deepcopy(tampered)
    new_digest = calculate_digest(canonicalize(rehashed["replay_record"]))
    rehashed["replay_record_digest"] = new_digest
    rehashed["signature_envelope"]["payload_digest"] = new_digest
    result = verify_signed_replay_bundle(rehashed, KEY)
    assert result["bundle_status"] == "SIGNATURE_NOT_VALID"
    assert result["trust_status"] == "WITHHELD"


def test_signed_bundle_rejects_private_fields():
    bundle = _bundle()
    bundle["replay_record"]["private_note"] = "synthetic"
    result = verify_signed_replay_bundle(bundle, KEY)
    assert result["bundle_status"] == "BUNDLE_INVALID"
    assert result["trust_status"] == "WITHHELD"
    assert result["evidence_trust_display"] == "NOT_TRUSTED"
    with pytest.raises(IntegrationError):
        sign_replay_record({"record_type": "INDEPENDENT_REPLAY"}, provider=None, identity=IDENTITY)


def test_manifest_links_modules_and_rejects_private_or_duplicates():
    entries = [
        {"module_id": "OVE-13", "record_id": "R-13", "record_digest": "a" * 64,
         "source_commit": "a"*40, "review_status": "NOT_REVIEWED"},
        {"module_id": "OVE-17", "record_id": "R-17", "record_digest": "b" * 64,
         "source_commit": "a"*40, "review_status": "NOT_REVIEWED"},
        {"module_id": "OVE-14", "record_id": "R-14", "record_digest": "c" * 64,
         "source_commit": "a"*40, "review_status": "NOT_REVIEWED"},
        {"module_id": "OVE-15", "record_id": "R-15", "record_digest": "d" * 64,
         "source_commit": "a"*40, "review_status": "NOT_REVIEWED"},
        {"module_id": "OVE-16", "record_id": "R-16", "record_digest": "e" * 64,
         "source_commit": "a"*40, "review_status": "NOT_REVIEWED"},
        {"module_id": "OVE-18", "record_id": "R-18", "record_digest": "f" * 64,
         "source_commit": "a"*40, "review_status": "NOT_REVIEWED"},
    ]
    manifest = create_evidence_manifest("1.2.8", entries, source_commit="a"*40)
    validate_evidence_manifest(manifest)
    assert manifest["review_status"] == "NOT_REVIEWED"

    dup = copy.deepcopy(entries)
    dup[1]["record_id"] = "R-13"
    with pytest.raises(ManifestError):
        create_evidence_manifest("1.2.8", dup, source_commit="a"*40)

    bad_status = copy.deepcopy(entries)
    bad_status[0]["review_status"] = "ACCEPTED"
    with pytest.raises(ManifestError):
        create_evidence_manifest("1.2.8", bad_status, source_commit="a"*40)

    private = copy.deepcopy(entries)
    private[0]["private_payload"] = "synthetic"
    with pytest.raises(ManifestError):
        create_evidence_manifest("1.2.8", private, source_commit="a"*40)


def test_dashboard_missing_source_fields_not_available():
    record = build_dashboard_record({"VERSION": "1.2.8", "ci_status": "success"})
    validate_dashboard_record(record)
    assert record["VERSION"] == "1.2.8"
    assert record["source_commit"] == NOT_AVAILABLE
    assert record["artifact_sha256"] == NOT_AVAILABLE
    assert record["checked_at"] == NOT_AVAILABLE
    bad = dict(record)
    bad["private_path"] = "synthetic"
    from oceanverify.dashboard import DashboardContractError
    with pytest.raises(DashboardContractError):
        validate_dashboard_record(bad)


def test_cli_dashboard_and_error_json(capsys, tmp_path):
    readings = tmp_path / "readings.json"
    readings.write_text(json.dumps({"VERSION": "1.2.8", "private_model": {"x": 1}}), encoding="utf-8")
    assert cli_main(["dashboard-validate", "--readings", str(readings)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True and data["exit_code"] == 0
    assert data["result"]["VERSION"] == "1.2.8" and "private_model" not in data["result"]

    bad_results = tmp_path / "results.json"
    bad_results.write_text("[]", encoding="utf-8")
    bad_policy = tmp_path / "policy.json"
    bad_policy.write_text(json.dumps({"policy_version": "1.0"}), encoding="utf-8")
    bad_record = tmp_path / "record.json"
    bad_record.write_text("{}", encoding="utf-8")
    assert cli_main(["convergence", "--record", str(bad_record),
                     "--results", str(bad_results), "--policy", str(bad_policy)]) == 2
    err = json.loads(capsys.readouterr().out)
    assert err["exit_code"] == 2 and err["error_class"] == "CONTRACT_ERROR"
    assert "ConvergenceContractError" in err["error_detail"]


def test_cli_replay_and_signature_json(capsys, tmp_path, monkeypatch):
    module = tmp_path / "synthetic_adapter.py"
    module.write_text(
        "def execute(inputs):\n"
        "    return {'total': sum(inputs['steps']), 'label': 'ok'}\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps(_package()), encoding="utf-8")
    env = tmp_path / "env.json"
    env.write_text(json.dumps(ENV), encoding="utf-8")

    assert cli_main(["replay", "--package", str(pkg), "--environment", str(env),
                     "--adapter", "synthetic_adapter:execute"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    assert data["result"]["record"]["comparison"] == "MATCH"
    assert data["result"]["record"]["review_status"] == "NOT_REVIEWED"

    provider = HmacSha256Provider({KEY_ID: KEY})
    payload = b'{"label":"ok","total":6}'
    envelope = create_envelope(payload, "application/json", IDENTITY, provider=provider, key_id=KEY_ID)
    env_file = tmp_path / "envelope.json"
    env_file.write_text(json.dumps(envelope), encoding="utf-8")
    payload_file = tmp_path / "payload.bin"
    payload_file.write_bytes(payload)

    assert cli_main(["verify-signature", "--envelope", str(env_file),
                     "--key-hex", KEY_HEX, "--payload", str(payload_file)]) == 0
    good = json.loads(capsys.readouterr().out)
    assert good["ok"] is True and good["result"]["status"] == "VALID"

    payload_file.write_bytes(payload + b"!")
    assert cli_main(["verify-signature", "--envelope", str(env_file),
                     "--key-hex", KEY_HEX, "--payload", str(payload_file)]) == 1
    bad = json.loads(capsys.readouterr().out)
    assert bad["ok"] is False and bad["exit_code"] == 1
    assert bad["error_class"] == "DOMAIN_STATUS_NOT_OK"
    assert bad["result"]["status"] == "INVALID"
    assert bad["result"]["reason"] == "PAYLOAD_DIGEST_MISMATCH"


def test_cli_uncertainty_convergence_cross_validate(capsys, tmp_path, monkeypatch):
    module = tmp_path / "synthetic_unc.py"
    module.write_text(
        "def analyze(record):\n"
        "    return {'nominal': 1.5, 'lower_bound': 1.0, 'upper_bound': 2.0}\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    unc_record = {
        "analysis_id": "UA-DEMO-01", "schema_version": "1.0",
        "source_reference": "PUBLIC-REF-01", "method_id": "INTERVAL_ANALYSIS",
        "assumptions": ["synthetic assumption"],
        "input_reference": "PUBLIC-INPUT-01", "output_reference": "PUBLIC-OUTPUT-01",
        "correlation_policy": {"mode": "DECLARED_INDEPENDENT", "statement": "synthetic"},
        "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
    }
    unc_file = tmp_path / "unc.json"
    unc_file.write_text(json.dumps(unc_record), encoding="utf-8")
    assert cli_main(["uncertainty", "--record", str(unc_file),
                     "--adapter", "synthetic_unc:analyze"]) == 0
    unc_out = json.loads(capsys.readouterr().out)
    assert unc_out["result"]["report"]["report_type"] == "UNCERTAINTY_ANALYSIS"
    assert unc_out["result"]["report"]["review_status"] == "NOT_REVIEWED"

    conv_record = {
        "study_id": "CV-DEMO-01", "schema_version": "1.0",
        "discretization_axis": "public-axis-label",
        "level_references": ["L1", "L2", "L3"],
        "observable_ids": ["obs-a"],
        "comparison_method": "OBSERVABLE_DIFFERENCE_RATIO",
        "acceptance_rule_reference": "RULE-REF-01",
        "source_revision": "a"*40,
        "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
    }
    conv_results = [
        {"observable_id": "obs-a", "level_id": "L1", "value": 1.0},
        {"observable_id": "obs-a", "level_id": "L2", "value": 1.4},
        {"observable_id": "obs-a", "level_id": "L3", "value": 1.55},
    ]
    conv_policy = {"policy_version": "1.0", "method": "OBSERVABLE_DIFFERENCE_RATIO",
                   "max_difference_ratio": 0.5}
    for name, obj in (("cr.json", conv_record), ("cres.json", conv_results), ("cpol.json", conv_policy)):
        (tmp_path / name).write_text(json.dumps(obj), encoding="utf-8")
    assert cli_main(["convergence", "--record", str(tmp_path / "cr.json"),
                     "--results", str(tmp_path / "cres.json"),
                     "--policy", str(tmp_path / "cpol.json")]) == 0
    conv_out = json.loads(capsys.readouterr().out)
    assert conv_out["result"]["classification"] == "CONVERGED"

    pair_record = {
        "comparison_id": "XV-DEMO-01", "schema_version": "1.0",
        "model_a_reference": "MODEL-A", "model_b_reference": "MODEL-B",
        "input_digest": "a" * 64,
        "output_digests": {"MODEL-A": "a" * 64, "MODEL-B": "a" * 64},
        "comparison_policy": {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"},
        "independence_declaration": {"status": "DECLARED_INDEPENDENT", "basis": "synthetic",
                                     "shared_data_sources": [], "shared_assumptions": []},
        "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
    }
    model_a = {"model_reference": "MODEL-A", "model_version": "v1", "output_digest": "a" * 64}
    model_b = {"model_reference": "MODEL-B", "model_version": "v1", "output_digest": "a" * 64}
    for name, obj in (("xr.json", pair_record), ("ma.json", model_a), ("mb.json", model_b)):
        (tmp_path / name).write_text(json.dumps(obj), encoding="utf-8")
    assert cli_main(["cross-validate", "--record", str(tmp_path / "xr.json"),
                     "--model-a", str(tmp_path / "ma.json"),
                     "--model-b", str(tmp_path / "mb.json")]) == 0
    xv_out = json.loads(capsys.readouterr().out)
    assert xv_out["result"]["classification"]["classification"] == "AGREE"
    assert xv_out["result"]["report"]["review_status"] == "NOT_REVIEWED"
