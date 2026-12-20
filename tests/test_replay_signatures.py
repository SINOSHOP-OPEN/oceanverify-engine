"""V1.2.5 OVE-13 (independent replay) and OVE-17 (signature envelope) tests.

All fixtures are synthetic software-test data. No private key, real project
model, engineering parameter or private execution environment is included.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from oceanverify.replay import (
    ReplayContractError,
    calculate_digest,
    canonicalize,
    capture_environment,
    compare_exact,
    compare_with_policy,
    create_replay_record,
    execute_replay,
    validate_comparison_policy,
    validate_replay_package,
    validate_replay_record,
)
from oceanverify.signatures import (
    HmacSha256Provider,
    SignatureContractError,
    SignatureTrustError,
    create_envelope,
    is_revoked,
    resolve_identity,
    serialize_envelope,
    validate_envelope,
    verify_payload_digest,
    verify_signature,
)

ROOT = Path(__file__).resolve().parents[1]
ENV = {"runtime": "python-test", "platform": "test-os"}
KEY = b"unit-test-shared-key-material"
IDENTITY = "ENG-ALICE"
KEY_ID = "k-demo"
PAYLOAD = b'{"label":"ok","total":6}'


class SumAdapter:
    """Synthetic public adapter: sums declared integer steps."""

    def __init__(self, transform=None, fail=False, leaky=False):
        self.calls = 0
        self._transform = transform
        self._fail = fail
        self._leaky = leaky

    def execute(self, inputs):
        self.calls += 1
        if self._fail:
            raise RuntimeError("synthetic adapter failure")
        if self._leaky:
            return {"total": sum(inputs["steps"]), "model_params": {"alpha": 1}}
        out = {"total": sum(inputs["steps"]), "label": "ok"}
        if self._transform is not None:
            out = self._transform(out)
        return out


def make_package(inputs=None, expected=None):
    inputs = {"case_id": "demo-case-01", "steps": [1, 2, 3]} if inputs is None else inputs
    expected = {"total": 6, "label": "ok"} if expected is None else expected
    return {
        "schema_version": "1.0",
        "package_id": "PKG-DEMO-01",
        "project_id": "OV-DEMO",
        "source_commit": "a"*40,
        "engine_version": "1.2.5",
        "inputs": inputs,
        "input_digest": calculate_digest(canonicalize(inputs)),
        "expected_outputs": expected,
        "expected_output_digest": calculate_digest(canonicalize(expected)),
        "verification_scope": "PUBLIC_METHOD_REPLAY",
    }


def make_policy(**overrides):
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


def make_envelope():
    provider = HmacSha256Provider({KEY_ID: KEY})
    return create_envelope(PAYLOAD, "application/json", IDENTITY,
                           provider=provider, key_id=KEY_ID)


# ---- OVE-13 positive path ----

def test_replay_exact_match_creates_not_reviewed_record():
    package = make_package()
    adapter = SumAdapter()
    env = capture_environment()
    assert env["runtime"].startswith("python-") and env["platform"]
    result = execute_replay(adapter, package, env)
    assert result["replay_status"] == "COMPLETED"
    assert result["adapter_invoked"] is True
    comparison = compare_with_policy(
        package["expected_outputs"], result["outputs"],
        {"policy_version": "1.0", "mode": "EXACT"},
    )
    assert comparison["comparison"] == "MATCH"
    record = create_replay_record(package, result, comparison)
    validate_replay_record(record)
    assert record["comparison"] == "MATCH"
    assert record["review_status"] == "NOT_REVIEWED"
    assert record["signature_status"] == "NOT_SIGNED"
    assert "outcome" not in record


def test_replay_selected_fields_match_and_mismatch():
    policy = {"policy_version": "1.0", "mode": "SELECTED_FIELDS", "fields": ["total"]}
    same = compare_with_policy({"total": 6, "label": "a"}, {"total": 6, "label": "b"}, policy)
    assert same["comparison"] == "MATCH"
    diff = compare_with_policy({"total": 6}, {"total": 7}, policy)
    assert diff["comparison"] == "MISMATCH"
    assert diff["differing_keys"] == ["total"]


def test_compare_not_comparable_when_not_comparable():
    assert compare_exact([1, 2], [1, 2])["comparison"] == "NOT_COMPARABLE"
    policy = {"policy_version": "1.0", "mode": "SELECTED_FIELDS", "fields": ["a", "c"]}
    result = compare_with_policy({"a": 1, "b": 2}, {"a": 1}, policy)
    assert result["comparison"] == "NOT_COMPARABLE"
    assert result["reason"] == "MISSING_DECLARED_FIELDS"


def test_canonicalize_and_digest_are_deterministic():
    assert canonicalize({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    assert calculate_digest(b"abc") == hashlib.sha256(b"abc").hexdigest()
    with pytest.raises(ValueError):
        canonicalize({"x": float("nan")})


def test_replay_private_outputs_blocked():
    adapter = SumAdapter(leaky=True)
    result = execute_replay(adapter, make_package(), ENV)
    assert result["replay_status"] == "BLOCKED"
    assert result["reason"] == "PRIVATE_FIELD_IN_OUTPUT"
    assert result["outputs"] == {}
    assert "model_params" not in json.dumps(result)


# ---- OVE-13 required negative cases ----

def test_replay_rejects_modified_input():
    package = make_package()
    package["inputs"]["steps"].append(4)
    adapter = SumAdapter()
    result = execute_replay(adapter, package, ENV)
    assert result["replay_status"] == "BLOCKED"
    assert result["reason"] == "INPUT_DIGEST_MISMATCH"
    assert result["adapter_invoked"] is False
    assert adapter.calls == 0
    with pytest.raises(ReplayContractError):
        validate_replay_package(package)


def test_replay_detects_output_mismatch():
    package = make_package()
    adapter = SumAdapter(transform=lambda out: dict(out, total=out["total"] + 1))
    result = execute_replay(adapter, package, ENV)
    assert result["replay_status"] == "COMPLETED"
    comparison = compare_exact(package["expected_outputs"], result["outputs"])
    assert comparison["comparison"] == "MISMATCH"
    assert "total" in comparison["differing_keys"]
    record = create_replay_record(package, result, comparison)
    assert record["comparison"] == "MISMATCH"


def test_replay_blocks_missing_environment():
    adapter = SumAdapter()
    result = execute_replay(adapter, make_package(), {"runtime": "python-test"})
    assert result["replay_status"] == "BLOCKED"
    assert result["reason"] == "ENVIRONMENT_MISSING"
    assert adapter.calls == 0


def test_replay_blocks_adapter_exception():
    adapter = SumAdapter(fail=True)
    result = execute_replay(adapter, make_package(), ENV)
    assert result["replay_status"] == "BLOCKED"
    assert result["reason"] == "ADAPTER_EXCEPTION:RuntimeError"
    assert result["adapter_invoked"] is True
    assert result["outputs"] == {}
    assert result["output_digest"] == ""


def test_replay_rejects_invalid_comparison_policy():
    bad_policies = [
        {"policy_version": "1.0", "mode": "APPROXIMATE"},
        {"policy_version": "1.0", "mode": "SELECTED_FIELDS"},
        {"policy_version": "1.0", "mode": "EXACT", "tolerance": 0.01},
        {"policy_version": "1.0", "mode": "SELECTED_FIELDS", "fields": ["a", "a"]},
        {"policy_version": "1.0", "mode": "SELECTED_FIELDS", "fields": ["private_seed"]},
    ]
    for policy in bad_policies:
        with pytest.raises(ReplayContractError):
            validate_comparison_policy(policy)
    with pytest.raises(ReplayContractError):
        compare_with_policy({"a": 1}, {"a": 1}, {"policy_version": "1.0", "mode": "TOLERANCE"})


def test_public_report_blocks_private_fields():
    package = make_package()
    result = execute_replay(SumAdapter(), package, ENV)
    comparison = compare_exact(package["expected_outputs"], result["outputs"])
    record = create_replay_record(package, result, comparison)

    bad = copy.deepcopy(record)
    bad["private_key"] = "synthetic"
    with pytest.raises(ReplayContractError):
        validate_replay_record(bad)

    bad_env = copy.deepcopy(record)
    bad_env["environment"]["internal_token"] = "synthetic"
    with pytest.raises(ReplayContractError):
        validate_replay_record(bad_env)

    bad_outcome = copy.deepcopy(record)
    bad_outcome["outcome"] = "PASS"
    with pytest.raises(ReplayContractError):
        validate_replay_record(bad_outcome)

    bad_package = make_package()
    bad_package["inputs"]["secret_seed"] = "synthetic"
    with pytest.raises(ReplayContractError):
        create_replay_record(bad_package, result, comparison)


# ---- OVE-17 positive path ----

def test_signature_hmac_valid_and_labelled_symmetric():
    envelope = make_envelope()
    assert envelope["scheme"] == "HMAC-SHA256"
    assert envelope["scheme_kind"] == "SYMMETRIC_MAC"
    result = verify_signature(envelope, KEY, payload=PAYLOAD, trust_policy=make_policy())
    assert result["status"] == "VALID"
    assert result["valid"] is True
    assert result["scheme_kind"] == "SYMMETRIC_MAC"
    assert result["is_digital_signature"] is False
    assert verify_payload_digest(envelope, PAYLOAD) is True
    assert json.loads(serialize_envelope(envelope).decode("utf-8")) == envelope


def test_signature_blocks_unavailable_asymmetric_provider():
    envelope = {
        "envelope_version": "1.0",
        "scheme": "ED25519",
        "scheme_kind": "ASYMMETRIC_SIGNATURE",
        "signer_identity": IDENTITY,
        "key_id": KEY_ID,
        "payload_type": "application/json",
        "payload_digest": hashlib.sha256(b"x").hexdigest(),
        "signature": base64.b64encode(b"\x01" * 64).decode("ascii"),
    }
    validate_envelope(envelope)
    result = verify_signature(envelope, b"\x02" * 32)
    assert result["status"] == "BLOCKED"
    assert result["reason"] == "PROVIDER_UNAVAILABLE"
    assert result["is_digital_signature"] is True
    assert result["valid"] is False


# ---- OVE-17 required negative cases ----

def test_signature_rejects_modified_payload():
    envelope = make_envelope()
    result = verify_signature(envelope, KEY, payload=PAYLOAD + b"!")
    assert result["status"] == "INVALID"
    assert result["valid"] is False
    assert result["reason"] == "PAYLOAD_DIGEST_MISMATCH"

    tampered = copy.deepcopy(envelope)
    tampered["payload_digest"] = hashlib.sha256(b"other").hexdigest()
    result = verify_signature(tampered, KEY)
    assert result["status"] == "INVALID"
    assert result["reason"] == "SIGNATURE_MISMATCH"


def test_signature_rejects_untrusted_identity():
    envelope = make_envelope()
    policy = make_policy(trusted_identities={
        "ENG-BOB": {"key_id": "k-other", "revoked": False},
    })
    result = verify_signature(envelope, KEY, trust_policy=policy)
    assert result["status"] == "REJECTED"
    assert result["reason"] == "UNTRUSTED_IDENTITY"
    assert result["valid"] is False


def test_signature_rejects_revoked_key():
    envelope = make_envelope()
    revoked_identity = make_policy()
    revoked_identity["trusted_identities"][IDENTITY]["revoked"] = True
    result = verify_signature(envelope, KEY, trust_policy=revoked_identity)
    assert result["status"] == "REJECTED"
    assert result["reason"] == "REVOKED_KEY"
    assert is_revoked(IDENTITY, revoked_identity) is True
    with pytest.raises(SignatureTrustError):
        resolve_identity(IDENTITY, revoked_identity)

    revoked_key = make_policy(revoked_key_ids=[KEY_ID])
    result = verify_signature(envelope, KEY, trust_policy=revoked_key)
    assert result["status"] == "REJECTED"
    assert result["reason"] == "REVOKED_KEY"
    assert resolve_identity(IDENTITY, make_policy())["key_id"] == KEY_ID


def test_signature_rejects_malformed_envelope():
    envelope = make_envelope()
    missing = copy.deepcopy(envelope)
    missing.pop("signature")
    bad_base64 = copy.deepcopy(envelope)
    bad_base64["signature"] = "not-base64!!"
    wrong_kind = copy.deepcopy(envelope)
    wrong_kind["scheme_kind"] = "ASYMMETRIC_SIGNATURE"
    extra = copy.deepcopy(envelope)
    extra["extra_field"] = "x"
    for bad in (missing, bad_base64, wrong_kind, extra):
        with pytest.raises(SignatureContractError):
            validate_envelope(bad)
        result = verify_signature(bad, KEY)
        assert result["status"] == "INVALID"
        assert result["valid"] is False
        assert result["reason"].startswith("MALFORMED_ENVELOPE")


def test_signature_rejects_symmetric_claim_when_asymmetric_required():
    envelope = make_envelope()
    policy = make_policy(require_asymmetric=True)
    result = verify_signature(envelope, KEY, trust_policy=policy)
    assert result["status"] == "REJECTED"
    assert result["reason"] == "ASYMMETRIC_REQUIRED"


def test_package_version_matches_version_file():
    import oceanverify

    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert oceanverify.__version__ == version
