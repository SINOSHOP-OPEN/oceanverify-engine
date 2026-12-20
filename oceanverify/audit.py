"""V1.2.8 independent audit and evidence-assurance checks (R6-01..R6-05).

This release freezes the feature set and adds no new analysis algorithm. It
provides reproducible checks over the public tree and over signed replay
evidence chains so that a third party can re-execute them:

- R6-01 signature terminology: HMAC-SHA256 stays typed SYMMETRIC_MAC and is
  never described as a public-key digital signature.
- R6-02 evidence-chain linkage: replay record digest, envelope payload digest,
  signature verification result and manifest entry must agree; mixed engine
  versions or source commits are reported instead of being linked silently.
- R6-03 CLI contract consistency: every subcommand emits the same JSON
  envelope, error class and exit code for equivalent situations.
- R6-04 remote replay provenance: the workflow downloads the exact commit
  tarball, extracts it into a clean directory and runs checks inside it.
- R6-05 capability/version consistency: the six capability entries and the
  release version identifiers agree with the files present in the tree.

Audit statuses are computed by script. They describe software execution and
evidence-record properties only; they are not a third-party audit opinion and
never establish physical validity, structural safety or regulatory compliance.
"""
from __future__ import annotations

import hashlib
import json
import platform
import re
import sys
import tempfile
from pathlib import Path

from .integration import validate_signed_replay_bundle, verify_signed_replay_bundle
from .manifest import validate_evidence_manifest
from .replay.canonicalize import calculate_digest, canonicalize
from .manifest import ManifestError
from .signatures import HmacSha256Provider
from .signatures.contract import BUILTIN_SCHEMES, SCHEME_KINDS

AUDIT_SCHEMA_VERSION = "1.0"
AUDIT_TYPE = "PUBLIC_REPOSITORY_SELF_AUDIT"
AUDIT_CHECK_IDS = ("R6-01", "R6-02", "R6-03", "R6-04", "R6-05")
AUDIT_PASS = "AUDIT_PASS"
AUDIT_FAIL = "AUDIT_FAIL"
NOT_AVAILABLE = "NOT_AVAILABLE"
REVIEW_STATUS = "NOT_REVIEWED"
CAPABILITY_IDS = ("OVE-13", "OVE-17", "OVE-14", "OVE-15", "OVE-16", "OVE-18")
CAPABILITY_FIELDS = (
    "module_id",
    "capability_name",
    "source_path",
    "doc_path",
    "test_path",
    "verification_scope",
    "boundary_statement",
)
AUDIT_LIMITATIONS = (
    "This audit is executed by repository scripts and is repeatable by any third party; "
    "it is not a third-party audit opinion and not a certification.",
    "Checks cover evidence-chain linkage, terminology, CLI contract consistency, workflow "
    "provenance and version/path consistency in the public tree only.",
    "An audit status describes software and evidence-record properties; it does not establish "
    "physical validity, structural safety or regulatory compliance.",
)
BOUNDARY_STATEMENT = (
    "An audit check result states that a listed software check executed with the recorded "
    "result. It is not an engineering PASS, not a physical validation and not an acceptance "
    "certificate."
)
CLI_ENVELOPE_FIELDS = (
    "cli_schema_version",
    "command",
    "ok",
    "exit_code",
    "error_class",
    "error_detail",
    "missing",
    "result",
)


def _read(root: Path, rel: str):
    path = root / rel
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _result(check_id: str, title: str, status: str, evidence: dict, detail: str = "") -> dict:
    return {
        "check_id": check_id,
        "title": title,
        "status": status,
        "detail": detail,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# R6-01 signature terminology
# ---------------------------------------------------------------------------

_TERM_FILES = ("signatures/contract.py", "signatures/providers.py", "signatures/verifier.py")
_TERM_SUFFIXES = (".py", ".md")


def _misleading_hmac_claims(root: Path) -> list:
    """Return public files that present HMAC as a public-key signing scheme
    without a negation on the same line."""
    negations = ("not ", "not a", "n't", "no ", "never", "不是", "不提供", "不能", "不得", "并非", "非公钥")
    hits = []
    candidates = []
    for sub in ("oceanverify", "standards"):
        base = root / sub
        if base.is_dir():
            candidates.extend(sorted(p for p in base.rglob("*") if p.suffix in _TERM_SUFFIXES))
    readme = root / "README.md"
    if readme.is_file():
        candidates.append(readme)
    for path in candidates:
        if "__pycache__" in path.parts:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        if path.name.startswith("test_"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if "hmac" not in low:
                continue
            if "digital signature" not in low and "数字签名" not in line:
                continue
            if any(neg in low for neg in negations):
                continue
            hits.append(rel + ":" + str(lineno))
    return hits


def check_r6_01_terminology(root: Path) -> dict:
    title = "signature terminology boundary (SYMMETRIC_MAC vs ASYMMETRIC_SIGNATURE)"
    texts = {rel: _read(root, "oceanverify/" + rel) for rel in _TERM_FILES}
    env_doc = _read(root, "standards/signature-envelope.md")
    readme = _read(root, "README.md")
    if any(v is None for v in texts.values()) or env_doc is None or readme is None:
        missing = [rel for rel, v in texts.items() if v is None]
        if env_doc is None:
            missing.append("standards/signature-envelope.md")
        if readme is None:
            missing.append("README.md")
        return _result("R6-01", title, NOT_AVAILABLE, {"missing": missing},
                       "required terminology files unavailable")

    provider_kind = getattr(HmacSha256Provider, "kind", None)
    builtin_map_ok = BUILTIN_SCHEMES == {"HMAC-SHA256": "SYMMETRIC_MAC"}
    kinds_ok = SCHEME_KINDS == {"SYMMETRIC_MAC", "ASYMMETRIC_SIGNATURE"}
    provider_kind_ok = provider_kind == "SYMMETRIC_MAC"
    docs_declare = (
        "SYMMETRIC_MAC" in texts["signatures/contract.py"]
        and "SYMMETRIC_MAC" in texts["signatures/providers.py"]
        and "SYMMETRIC_MAC" in env_doc
    )
    providers_norm = " ".join(texts["signatures/providers.py"].split()).lower()
    readme_norm = " ".join(readme.split()).lower()
    docs_deny = (
        "not a digital signature" in providers_norm
        and "not a public-key digital signature" in readme_norm
    )
    misleading = _misleading_hmac_claims(root)
    passed = builtin_map_ok and kinds_ok and provider_kind_ok and docs_declare and docs_deny and not misleading
    evidence = {
        "builtin_scheme_map_ok": builtin_map_ok,
        "hmac_provider_kind": provider_kind,
        "scheme_kinds_ok": kinds_ok,
        "docs_declare_symmetric_mac": docs_declare,
        "docs_deny_digital_signature_claim": docs_deny,
        "misleading_claims": misleading,
    }
    return _result("R6-01", title, AUDIT_PASS if passed else AUDIT_FAIL, evidence,
                   "" if passed else "terminology boundary mismatch")


# ---------------------------------------------------------------------------
# R6-02 evidence-chain linkage
# ---------------------------------------------------------------------------

def audit_evidence_chain(bundle: dict, manifest: dict, *, public_key: bytes | None = None,
                         trust_policy: dict | None = None,
                         expected_source_commit: str | None = None,
                         expected_repository: str | None = None) -> dict:
    """Audit Replay Record -> Record Digest -> Signature Envelope -> Trust
    Verification -> Evidence Manifest without claiming engineering validity.

    The result separates four concepts explicitly:

    - ``chain_status``: CHAIN_COMPLETE / CHAIN_INCOMPLETE / CHAIN_MISMATCH
      (whether manifest entries and cross-version links agree; says nothing
      about trust or engineering validity);
    - ``integrity_status``: INTEGRITY_VALID / INTEGRITY_INVALID (digests match
      the content and the envelope binds the same digest);
    - ``trust_verification_status``: TRUST_VERIFIED / TRUST_NOT_VERIFIED /
      NOT_AVAILABLE and ``trust_verified`` boolean (signature verified under
      the supplied key and trust policy; HMAC yields MAC_VERIFIED, never a
      public-key identity claim);
    - ``engineering_validity``: always NOT_JUDGED.

    ``expected_source_commit`` / ``expected_repository`` compare the manifest
    trust root against the commit/repository the verifier actually audited.
    """
    findings = []
    links = {
        "replay_record_digest_bound": False,
        "envelope_payload_digest_bound": False,
        "manifest_entry_bound": False,
        "manifest_engine_version_match": False,
        "manifest_source_commit_match": False,
        "manifest_trust_root_match": NOT_AVAILABLE,
        "signature_status": NOT_AVAILABLE,
    }
    trust_status = NOT_AVAILABLE
    trust_verification_status = "NOT_AVAILABLE"
    trust_verified = False
    evidence_trust_display = "NOT_TRUSTED"
    integrity_status = "INTEGRITY_INVALID"
    signature_verification = None
    manifest_trust_status = "NOT_AVAILABLE"
    base = {
        "audit_type": "EVIDENCE_CHAIN_AUDIT",
        "schema_version": AUDIT_SCHEMA_VERSION,
        "trust_verified": False,
        "engineering_validity": "NOT_JUDGED",
        "replay_match_produces_pass": False,
        "review_status": REVIEW_STATUS,
        "limitations": list(AUDIT_LIMITATIONS),
    }

    if isinstance(manifest, dict):
        base["manifest_source_repository"] = manifest.get("source_repository", NOT_AVAILABLE)
        base["manifest_source_commit"] = manifest.get("source_commit", NOT_AVAILABLE)
        base["manifest_trust_policy_version"] = manifest.get("trust_policy_version", NOT_AVAILABLE)

    try:
        validate_signed_replay_bundle(bundle)
    except Exception as exc:  # integration/contract errors
        return dict(base, chain_status="CHAIN_MISMATCH", integrity_status=integrity_status,
                    links=links, trust_status="WITHHELD",
                    trust_verification_status="TRUST_NOT_VERIFIED",
                    manifest_trust_status=NOT_AVAILABLE,
                    evidence_trust_display="NOT_TRUSTED",
                    findings=["BUNDLE_INVALID:" + str(exc)])
    try:
        validate_evidence_manifest(manifest)
    except (ManifestError, ValueError) as exc:
        return dict(base, chain_status="CHAIN_MISMATCH", integrity_status=integrity_status,
                    links=links, trust_status="WITHHELD",
                    trust_verification_status="TRUST_NOT_VERIFIED",
                    manifest_trust_status=NOT_AVAILABLE,
                    evidence_trust_display="NOT_TRUSTED",
                    findings=["MANIFEST_INVALID:" + str(exc)])

    record = bundle["replay_record"]
    recomputed = calculate_digest(canonicalize(record))
    links["replay_record_digest_bound"] = recomputed == bundle["replay_record_digest"]
    if not links["replay_record_digest_bound"]:
        findings.append("REPLAY_RECORD_MODIFIED")
    links["envelope_payload_digest_bound"] = (
        bundle["signature_envelope"]["payload_digest"] == bundle["replay_record_digest"]
    )
    if not links["envelope_payload_digest_bound"]:
        findings.append("ENVELOPE_DIGEST_MISMATCH")
    if links["replay_record_digest_bound"] and links["envelope_payload_digest_bound"]:
        integrity_status = "INTEGRITY_VALID"

    entries = manifest["entries"]
    ove13 = [e for e in entries if e["module_id"] == "OVE-13"]
    matching = [e for e in ove13 if e["record_digest"] == recomputed]
    links["manifest_entry_bound"] = bool(matching)
    if not matching:
        findings.append("MISSING_MANIFEST_ENTRY:OVE-13")
    links["manifest_engine_version_match"] = manifest["engine_version"] == record["engine_version"]
    if not links["manifest_engine_version_match"]:
        findings.append("CROSS_VERSION_LINK:engine_version")
    if matching:
        links["manifest_source_commit_match"] = all(
            e["source_commit"] == record["source_commit"]
            and e["source_commit"] == manifest["source_commit"] for e in matching
        )
    if not links["manifest_source_commit_match"]:
        findings.append("CROSS_VERSION_LINK:source_commit")

    if expected_source_commit is None and expected_repository is None:
        links["manifest_trust_root_match"] = NOT_AVAILABLE
        manifest_trust_status = "NOT_AVAILABLE"
    else:
        repo_ok = (expected_repository is None
                   or manifest["source_repository"] == expected_repository)
        commit_ok = (expected_source_commit is None
                     or manifest["source_commit"] == expected_source_commit)
        root_ok = repo_ok and commit_ok
        links["manifest_trust_root_match"] = root_ok
        manifest_trust_status = "TRUSTED_SOURCE" if root_ok else "UNTRUSTED_SOURCE"
        if not root_ok:
            findings.append("UNTRUSTED_MANIFEST_SOURCE")

    if public_key is None:
        links["signature_status"] = NOT_AVAILABLE
        trust_status = "NOT_AVAILABLE"
        trust_verification_status = "NOT_AVAILABLE"
        findings.append("SIGNATURE_NOT_VERIFIED:NO_PUBLIC_KEY")
    else:
        signature_verification = verify_signed_replay_bundle(
            bundle, public_key, trust_policy=trust_policy
        )
        verified = signature_verification["bundle_status"] == "SIGNED_REPLAY_VERIFIED"
        vclass = signature_verification.get("verification_class", "NOT_VERIFIED")
        links["signature_status"] = vclass if verified else "NOT_VERIFIED"
        links["verification_class"] = vclass
        trust_status = signature_verification["trust_status"]
        trust_verified = bool(verified)
        trust_verification_status = (
            signature_verification.get("trust_verification_status")
            or ("TRUST_VERIFIED" if verified else "TRUST_NOT_VERIFIED")
        )
        evidence_trust_display = signature_verification["evidence_trust_display"]
        base["trust_policy_version"] = signature_verification.get("trust_policy_version")
        if not verified:
            findings.append("SIGNATURE_NOT_VERIFIED:" + str(signature_verification.get("reason", "")))

    if integrity_status == "INTEGRITY_INVALID":
        chain_status = "CHAIN_MISMATCH"
    elif findings:
        chain_status = "CHAIN_INCOMPLETE"
    else:
        chain_status = "CHAIN_COMPLETE"

    return dict(
        base,
        chain_status=chain_status,
        integrity_status=integrity_status,
        links=links,
        trust_status=trust_status,
        trust_verification_status=trust_verification_status,
        trust_verified=trust_verified,
        manifest_trust_status=manifest_trust_status,
        evidence_trust_display=evidence_trust_display,
        signature_reason=(signature_verification or {}).get("reason", NOT_AVAILABLE),
        findings=findings,
    )


def check_r6_02_chain_contract(root: Path) -> dict:
    title = "evidence-chain linkage and cross-version protection"
    files = {
        "integration.py": "oceanverify/integration.py",
        "manifest.py": "oceanverify/manifest.py",
        "doc": "standards/integration-manifest.md",
    }
    texts = {k: _read(root, rel) for k, rel in files.items()}
    missing = [files[k] for k, v in texts.items() if v is None]
    if missing:
        return _result("R6-02", title, NOT_AVAILABLE, {"missing": missing},
                       "chain contract files unavailable")
    required_symbols = (
        "sign_replay_record",
        "validate_signed_replay_bundle",
        "verify_signed_replay_bundle",
        "summarize_replay_outcome",
        "audit_evidence_chain",
    )
    symbols_ok = all(s in texts["integration.py"] for s in required_symbols[:4]) and (
        "audit_evidence_chain" in (_read(root, "oceanverify/audit.py") or "")
    )
    digest_binding_ok = (
        "replay_record_digest" in texts["integration.py"]
        and "payload_digest" in texts["integration.py"]
        and "WITHHELD" in texts["integration.py"]
    )
    manifest_ok = (
        "record_digest" in texts["manifest.py"]
        and "source_commit" in texts["manifest.py"]
        and "engine_version" in texts["manifest.py"]
    )
    withheld_ok = "evidence_trust_display" in texts["integration.py"] and "NOT_TRUSTED" in texts["integration.py"]
    doc_ok = all(x in texts["doc"] for x in ("payload_digest", "record_digest", "source_commit", "engine_version"))
    passed = symbols_ok and digest_binding_ok and manifest_ok and withheld_ok and doc_ok
    evidence = {
        "required_symbols_ok": symbols_ok,
        "digest_binding_tokens_ok": digest_binding_ok,
        "manifest_binding_tokens_ok": manifest_ok,
        "withheld_display_tokens_ok": withheld_ok,
        "doc_tokens_ok": doc_ok,
        "integration_sha256": _sha256_text(texts["integration.py"]),
        "manifest_sha256": _sha256_text(texts["manifest.py"]),
    }
    return _result("R6-02", title, AUDIT_PASS if passed else AUDIT_FAIL, evidence,
                   "" if passed else "chain contract tokens mismatch")


# ---------------------------------------------------------------------------
# R6-03 CLI envelope consistency
# ---------------------------------------------------------------------------

def _cli_matrix():
    """Run synthetic CLI fixtures across subcommands and error classes."""
    from .cli import ENVELOPE_FIELDS as ENV_FIELDS, dispatch
    from .replay import compare_exact, create_replay_record, execute_replay
    from .signatures import create_envelope

    rows = []

    def record_row(env, command, case, want_exit, want_class):
        rows.append({
            "command": command,
            "case": case,
            "exit_code": env.get("exit_code"),
            "error_class": env.get("error_class"),
            "envelope_keys_ok": set(env) == set(ENV_FIELDS),
            "ok_matches_exit": env.get("ok") is (env.get("exit_code") == 0),
            "expected_exit_ok": env.get("exit_code") == want_exit,
            "expected_class_ok": env.get("error_class") == want_class,
            "missing_is_list": isinstance(env.get("missing"), list),
        })

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        key = b"audit-fixture-shared-key"
        ident = "ENG-AUDIT"
        key_id = "k-audit"
        provider = HmacSha256Provider({key_id: key})
        inputs = {"case_id": "audit-case", "steps": [1, 2, 3]}
        expected = {"total": 6, "label": "ok"}
        package = {
            "schema_version": "1.0",
            "package_id": "PKG-AUDIT-01",
            "project_id": "OV-AUDIT",
            "source_commit": "0123456789abcdef",
            "engine_version": "fixture",
            "inputs": inputs,
            "input_digest": calculate_digest(canonicalize(inputs)),
            "expected_outputs": expected,
            "expected_output_digest": calculate_digest(canonicalize(expected)),
            "verification_scope": "PUBLIC_METHOD_REPLAY",
        }

        class _Adapter:
            def execute(self, values):
                return {"total": sum(values["steps"]), "label": "ok"}

        env_rec = {"runtime": "audit-fixture", "platform": "test"}
        result = execute_replay(_Adapter(), package, env_rec)
        comparison = compare_exact(package["expected_outputs"], result["outputs"])
        replay_record = create_replay_record(package, result, comparison)

        adapter_file = base / "audit_adapter.py"
        adapter_file.write_text(
            "def execute(inputs):\n    return {'total': sum(inputs['steps']), 'label': 'ok'}\n",
            encoding="utf-8",
        )
        adapter_unc = base / "audit_unc.py"
        adapter_unc.write_text(
            "def analyze(record):\n    return {'nominal': 0.5, 'lower_bound': 0.1, 'upper_bound': 0.9}\n",
            encoding="utf-8",
        )
        import sys
        sys.path.insert(0, str(base))
        try:
            files = {}
            def put(name, obj):
                path = base / name
                path.write_text(json.dumps(obj), encoding="utf-8")
                files[name] = path
                return path

            put("package.json", package)
            put("env.json", env_rec)
            put("record.json", replay_record)
            payload = b'{"label":"ok","total":6}'
            envelope = create_envelope(payload, "application/json", ident, provider=provider, key_id=key_id)
            env_path = put("envelope.json", envelope)
            payload_path = base / "payload.bin"
            payload_path.write_bytes(payload)
            bad_payload = base / "bad_payload.bin"
            bad_payload.write_bytes(payload + b"!")

            unc_record = {
                "analysis_id": "UA-AUDIT-01", "schema_version": "1.0",
                "source_reference": "PUBLIC-REF-01", "method_id": "INTERVAL_ANALYSIS",
                "assumptions": ["synthetic fixture"],
                "input_reference": "PUBLIC-IN-01", "output_reference": "PUBLIC-OUT-01",
                "correlation_policy": {"mode": "DECLARED_INDEPENDENT", "statement": "fixture"},
                "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
            }
            put("unc.json", unc_record)
            conv_record = {
                "study_id": "CV-AUDIT-01", "schema_version": "1.0",
                "discretization_axis": "fixture-axis",
                "level_references": ["L1", "L2", "L3"],
                "observable_ids": ["obs-a"],
                "comparison_method": "OBSERVABLE_DIFFERENCE_RATIO",
                "acceptance_rule_reference": "RULE-01",
                "source_revision": "0123456789abcdef",
                "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
            }
            put("conv.json", conv_record)
            put("conv_results.json", [
                {"observable_id": "obs-a", "level_id": "L1", "value": 1.0},
                {"observable_id": "obs-a", "level_id": "L2", "value": 1.2},
                {"observable_id": "obs-a", "level_id": "L3", "value": 1.3},
            ])
            put("conv_policy.json", {"policy_version": "1.0", "method": "OBSERVABLE_DIFFERENCE_RATIO",
                                     "max_difference_ratio": 0.5})
            pair_record = {
                "comparison_id": "XV-AUDIT-01", "schema_version": "1.0",
                "model_a_reference": "MODEL-A", "model_b_reference": "MODEL-B",
                "input_digest": "a" * 64,
                "output_digests": {"MODEL-A": "a" * 64, "MODEL-B": "a" * 64},
                "comparison_policy": {"policy_version": "1.0", "mode": "DIGEST_EQUALITY"},
                "independence_declaration": {"status": "DECLARED_INDEPENDENT", "basis": "fixture",
                                             "shared_data_sources": [], "shared_assumptions": []},
                "limitations": ["synthetic fixture"], "review_status": "NOT_REVIEWED",
            }
            put("pair.json", pair_record)
            put("model_a.json", {"model_reference": "MODEL-A", "model_version": "v1", "output_digest": "a" * 64})
            put("model_b.json", {"model_reference": "MODEL-B", "model_version": "v1", "output_digest": "a" * 64})
            put("readings.json", {"VERSION": "fixture", "ci_status": "success"})
            entries = []
            for i, mid in enumerate(CAPABILITY_IDS):
                entries.append({
                    "module_id": mid, "record_id": "AUD-" + mid,
                    "record_digest": ("%x" % (i + 1)) * 64,
                    "source_commit": "a"*40, "review_status": "NOT_REVIEWED",
                })
            put("entries.json", {"engine_version": "fixture", "source_commit": "a"*40, "entries": entries})
            put("demo_record.json", {"broken": True})

            cases = [
                ("replay", ["replay", "--package", str(files["package.json"]),
                            "--environment", str(files["env.json"]),
                            "--adapter", "audit_adapter:execute"], 0, None),
                ("verify-signature", ["verify-signature", "--envelope", str(env_path),
                                      "--key-hex", key.hex(), "--payload", str(payload_path)], 0, None),
                ("uncertainty", ["uncertainty", "--record", str(files["unc.json"]),
                                 "--adapter", "audit_unc:analyze"], 0, None),
                ("convergence", ["convergence", "--record", str(files["conv.json"]),
                                 "--results", str(files["conv_results.json"]),
                                 "--policy", str(files["conv_policy.json"])], 0, None),
                ("cross-validate", ["cross-validate", "--record", str(files["pair.json"]),
                                    "--model-a", str(files["model_a.json"]),
                                    "--model-b", str(files["model_b.json"])], 0, None),
                ("dashboard-validate", ["dashboard-validate", "--readings", str(files["readings.json"])], 0, None),
                ("manifest", ["manifest", "--entries", str(files["entries.json"])], 0, None),
            ]
            for command, argv, want_exit, want_class in cases:
                env, _ = dispatch(argv)
                record_row(env, command, "success", want_exit, want_class)

            env, _ = dispatch(["verify-signature", "--envelope", str(env_path),
                               "--key-hex", key.hex(), "--payload", str(bad_payload)])
            record_row(env, "verify-signature", "domain_negative", 1, "DOMAIN_STATUS_NOT_OK")

            env, _ = dispatch(["convergence", "--record", str(files["demo_record.json"]),
                               "--results", str(files["conv_results.json"]),
                               "--policy", str(files["conv_policy.json"])])
            record_row(env, "convergence", "contract_error", 2, "CONTRACT_ERROR")

            env, _ = dispatch(["uncertainty", "--record", str(base / "absent.json")])
            record_row(env, "uncertainty", "input_unavailable", 2, "INPUT_UNAVAILABLE")
            rows[-1]["missing_lists_path"] = bool(env.get("missing"))
        finally:
            sys.path.remove(str(base))
    return rows


def _cli_negative_rows():
    """Negative paths for every subcommand plus an adapter that raises."""
    from .cli import dispatch

    rows = []

    def row(env, command, case, want_exit, want_class):
        detail = env.get("error_detail")
        rows.append({
            "command": command,
            "case": case,
            "exit_code": env.get("exit_code"),
            "error_class": env.get("error_class"),
            "envelope_keys_ok": set(env) == set(CLI_ENVELOPE_FIELDS),
            "ok_matches_exit": env.get("ok") is (env.get("exit_code") == 0),
            "expected_exit_ok": env.get("exit_code") == want_exit,
            "expected_class_ok": env.get("error_class") == want_class,
            "missing_is_list": isinstance(env.get("missing"), list),
            "detail_is_str_or_none": detail is None or isinstance(detail, str),
        })

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        absent = base / "absent.json"
        bad_json = base / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        empty = base / "empty.json"
        empty.write_text("{}", encoding="utf-8")
        (base / "boom_adapter.py").write_text(
            "def explode(inputs):\n"
            "    raise RuntimeError('secret-key-material at ' + __file__)\n",
            encoding="utf-8",
        )
        import importlib
        sys.path.insert(0, str(base))
        try:
            importlib.invalidate_caches()
            missing_cases = [
                ("replay", ["replay", "--package", str(absent)]),
                ("verify-signature", ["verify-signature", "--envelope", str(absent), "--key-hex", "00"]),
                ("uncertainty", ["uncertainty", "--record", str(absent)]),
                ("convergence", ["convergence", "--record", str(absent),
                                 "--results", str(absent), "--policy", str(absent)]),
                ("cross-validate", ["cross-validate", "--record", str(absent),
                                    "--model-a", str(absent), "--model-b", str(absent)]),
                ("dashboard-validate", ["dashboard-validate", "--readings", str(absent)]),
                ("manifest", ["manifest", "--entries", str(absent)]),
            ]
            for command, argv in missing_cases:
                env, _ = dispatch(argv)
                row(env, command, "missing_input", 2, "INPUT_UNAVAILABLE")
            bad_cases = [
                ("manifest", ["manifest", "--entries", str(empty)]),
                ("uncertainty", ["uncertainty", "--record", str(empty)]),
                ("convergence", ["convergence", "--record", str(empty),
                                 "--results", str(empty), "--policy", str(empty)]),
                ("cross-validate", ["cross-validate", "--record", str(empty),
                                    "--model-a", str(empty), "--model-b", str(empty)]),
                ("dashboard-validate", ["dashboard-validate", "--readings", str(bad_json)]),
            ]
            for command, argv in bad_cases:
                env, _ = dispatch(argv)
                row(env, command, "invalid_or_contract_input", 2, env.get("error_class"))
            env, _ = dispatch(["replay"])
            row(env, "replay", "usage_error", 2, "USAGE_ERROR")
            env, _ = dispatch(["no-such-command"])
            row(env, "unknown", "unknown_command", 2, "USAGE_ERROR")
            boom_pkg = base / "boom_package.json"
            boom_pkg.write_text(json.dumps({
                "schema_version": "1.0", "package_id": "PKG-BOOM-01",
                "project_id": "OV-BOOM", "source_commit": "a"*40,
                "engine_version": "fixture", "inputs": {"steps": [1]},
                "input_digest": calculate_digest(canonicalize({"steps": [1]})),
                "expected_outputs": {"total": 1},
                "expected_output_digest": calculate_digest(canonicalize({"total": 1})),
                "verification_scope": "PUBLIC_METHOD_REPLAY",
            }), encoding="utf-8")
            env, _ = dispatch(["replay", "--package", str(boom_pkg),
                               "--adapter", "boom_adapter:explode"])
            detail = str(env.get("error_detail") or "")
            rows.append({
                "command": "replay",
                "case": "internal_error_sanitized",
                "exit_code": env.get("exit_code"),
                "error_class": env.get("error_class"),
                "envelope_keys_ok": set(env) == set(CLI_ENVELOPE_FIELDS),
                "ok_matches_exit": env.get("ok") is False,
                "expected_exit_ok": env.get("exit_code") == 1,
                "expected_class_ok": env.get("error_class") == "DOMAIN_STATUS_NOT_OK",
                "missing_is_list": isinstance(env.get("missing"), list),
                "detail_is_str_or_none": isinstance(env.get("error_detail"), str),
                "no_path_leak": str(base) not in detail and "boom_adapter" not in detail,
                "no_secret_leak": "secret-key-material" not in detail,
            })
            env, _ = dispatch(["audit", "--root", str(base / "absent_root")])
            row(env, "audit", "root_unavailable", 3, "AUDIT_INCOMPLETE")
            env, _ = dispatch(["audit-package", "--root", str(base / "absent_root")])
            row(env, "audit-package", "root_unavailable", 1, "DOMAIN_STATUS_NOT_OK")
        finally:
            sys.path.remove(str(base))
    return rows


def check_r6_03_cli_contract() -> dict:
    title = "CLI JSON envelope, error class and exit-code consistency"
    try:
        rows = _cli_matrix() + _cli_negative_rows()
    except Exception as exc:
        return _result("R6-03", title, AUDIT_FAIL,
                       {"error": exc.__class__.__name__ + ": " + str(exc), "rows": []},
                       "CLI matrix could not execute")
    passed = bool(rows) and all(
        r["envelope_keys_ok"] and r["ok_matches_exit"] and r["expected_exit_ok"]
        and r["expected_class_ok"] and r["missing_is_list"]
        and r.get("detail_is_str_or_none", True)
        and r.get("missing_lists_path", True)
        and r.get("no_path_leak", True) and r.get("no_secret_leak", True)
        for r in rows
    )
    return _result("R6-03", title, AUDIT_PASS if passed else AUDIT_FAIL,
                   {"envelope_fields": list(CLI_ENVELOPE_FIELDS), "rows": rows},
                   "" if passed else "CLI envelope or exit-code mismatch")


# ---------------------------------------------------------------------------
# R6-04 remote replay provenance
# ---------------------------------------------------------------------------

def check_r6_04_remote_replay(root: Path) -> dict:
    title = "remote tarball replay provenance"
    rel = ".github/workflows/remote-replay.yml"
    workflow = _read(root, rel)
    if workflow is None:
        return _result("R6-04", title, NOT_AVAILABLE, {"missing": [rel]},
                       "remote replay workflow unavailable")
    tokens = {
        "triggers_on_push": "push:" in workflow,
        "exact_sha_tarball": "${{ github.sha }}" in workflow and "/tarball/" in workflow,
        "clean_extract_dir": "rm -rf remote" in workflow and "mkdir -p remote" in workflow,
        "tarball_digest_recorded": "sha256sum" in workflow,
        "runs_inside_extracted_tree": "working-directory: remote" in workflow,
        "no_repo_checkout": "actions/checkout" not in workflow,
        "no_actions_cache": "actions/cache" not in workflow,
        "no_pip_cache": "--no-cache-dir" in workflow,
        "no_git_dir_required": "test ! -e .git" in workflow,
        "runs_pytest": "pytest" in workflow,
        "runs_public_gate": "gate_public.py" in workflow,
        "runs_version_gate": "verify_version.py" in workflow,
        "runs_public_audit": "oceanverify.cli audit" in workflow,
        "import_origin_guard": "oceanverify.__file__" in workflow,
        "records_python_version": ("python -VV" in workflow or "python --version" in workflow),
        "records_os": "uname -a" in workflow,
        "records_pip_freeze": "pip freeze" in workflow,
        "clears_pythonpath": ("unset PYTHONPATH" in workflow or "PYTHONPATH=" in workflow),
        "records_commit_digest": "commit=${{ github.sha }}" in workflow,
    }
    passed = all(tokens.values())
    evidence = {"checks": tokens, "workflow_sha256": _sha256_text(workflow)}
    return _result("R6-04", title, AUDIT_PASS if passed else AUDIT_FAIL, evidence,
                   "" if passed else "workflow provenance token missing")


# ---------------------------------------------------------------------------
# R6-05 capability and version consistency
# ---------------------------------------------------------------------------

def check_r6_05_capability_consistency(root: Path) -> dict:
    title = "six capability entries and release version consistency"
    files = {
        "VERSION": "VERSION",
        "pyproject": "pyproject.toml",
        "package": "oceanverify/__init__.py",
        "changelog": "standards/CHANGELOG.md",
        "readme": "README.md",
        "registry": "registry/capabilities.json",
    }
    texts = {k: _read(root, rel) for k, rel in files.items()}
    missing = [files[k] for k, v in texts.items() if v is None]
    if missing:
        return _result("R6-05", title, NOT_AVAILABLE, {"missing": missing},
                       "version or capability files unavailable")

    version = texts["VERSION"].strip()
    py = re.search(r'^version\s*=\s*"([^"]+)"', texts["pyproject"], re.M)
    pkg = re.search(r'__version__\s*=\s*"([^"]+)"', texts["package"])
    top = re.search(r"^##\s+(\d+\.\d+\.\d+)", texts["changelog"], re.M)
    version_checks = {
        "pyproject_matches": bool(py and py.group(1) == version),
        "package_matches": bool(pkg and pkg.group(1) == version),
        "changelog_top_matches": bool(top and top.group(1) == version),
        "readme_declares_version": ("V" + version) in texts["readme"],
    }
    try:
        registry = json.loads(texts["registry"])
    except Exception as exc:
        return _result("R6-05", title, AUDIT_FAIL,
                       {"version": version, "version_checks": version_checks,
                        "registry_error": exc.__class__.__name__},
                       "capability registry is not valid JSON")
    rows = []
    registry_ok = (
        registry.get("schema_version") == "1.0"
        and isinstance(registry.get("capabilities"), list)
        and [c.get("module_id") for c in registry["capabilities"]] == list(CAPABILITY_IDS)
        and registry.get("engine_version") == version
    )
    for item in registry.get("capabilities", []):
        if not isinstance(item, dict):
            rows.append({"module_id": None, "fields_ok": False})
            continue
        fields_ok = set(item) == set(CAPABILITY_FIELDS) and all(
            isinstance(item.get(k), str) and item.get(k).strip() for k in CAPABILITY_FIELDS
        )
        source_ok = fields_ok and (root / item["source_path"]).exists()
        doc_ok = fields_ok and (root / item["doc_path"]).is_file()
        test_ok = fields_ok and (root / item["test_path"]).is_file()
        rows.append({
            "module_id": item.get("module_id"),
            "fields_ok": bool(fields_ok),
            "source_exists": bool(source_ok),
            "doc_exists": bool(doc_ok),
            "test_exists": bool(test_ok),
        })
    paths_ok = len(rows) == len(CAPABILITY_IDS) and all(
        r["fields_ok"] and r["source_exists"] and r["doc_exists"] and r["test_exists"] for r in rows
    )
    passed = registry_ok and paths_ok and all(version_checks.values())
    evidence = {
        "version": version,
        "version_checks": version_checks,
        "registry_ok": registry_ok,
        "capability_rows": rows,
        "registry_sha256": _sha256_text(texts["registry"]),
    }
    return _result("R6-05", title, AUDIT_PASS if passed else AUDIT_FAIL, evidence,
                   "" if passed else "version or capability path mismatch")


# ---------------------------------------------------------------------------
# Aggregate audit
# ---------------------------------------------------------------------------

def run_public_audit(root) -> dict:
    root = Path(root)
    if not root.is_dir():
        checks = [
            _result(cid, "public tree unavailable", NOT_AVAILABLE, {"root_exists": False}, "root not found")
            for cid in AUDIT_CHECK_IDS
        ]
    else:
        checks = [
            check_r6_01_terminology(root),
            check_r6_02_chain_contract(root),
            check_r6_03_cli_contract(),
            check_r6_04_remote_replay(root),
            check_r6_05_capability_consistency(root),
        ]
    passed = sum(1 for c in checks if c["status"] == AUDIT_PASS)
    failed = sum(1 for c in checks if c["status"] == AUDIT_FAIL)
    unavailable = sum(1 for c in checks if c["status"] == NOT_AVAILABLE)
    ok = failed == 0 and unavailable == 0
    version = ""
    vf = root / "VERSION"
    if vf.is_file():
        version = vf.read_text(encoding="utf-8", errors="replace").strip()
    return {
        "audit_type": AUDIT_TYPE,
        "audit_schema_version": AUDIT_SCHEMA_VERSION,
        "engine_version": version,
        "ok": ok,
        "summary": {
            "total": len(checks),
            "passed": passed,
            "failed": failed,
            "not_available": unavailable,
        },
        "checks": checks,
        "review_status": REVIEW_STATUS,
        "boundary_statement": BOUNDARY_STATEMENT,
        "limitations": list(AUDIT_LIMITATIONS),
    }


# ---------------------------------------------------------------------------
# OVC-07: third-party read-only audit package with external digest anchors
# ---------------------------------------------------------------------------

_AUDIT_PACKAGE_EXCLUDE_DIRS = {
    ".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv", "venv",
    "*.egg-info", ".mypy_cache", ".ruff_cache", "htmlcov",
}
_AUDIT_PACKAGE_TEXT_SUFFIXES = {
    ".py", ".md", ".json", ".yaml", ".yml", ".toml", ".txt", ".cfg", ".ini",
    ".txt", ".sh", ".example", "",
}


def _public_tree_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        parts = set(rel.parts)
        if parts & _AUDIT_PACKAGE_EXCLUDE_DIRS:
            continue
        if any(p.endswith(".egg-info") for p in rel.parts):
            continue
        if path.suffix.lower() not in _AUDIT_PACKAGE_TEXT_SUFFIXES and path.name not in {
            "VERSION", "LICENSE", "CNAME", "Dockerfile", "Makefile",
        }:
            continue
        files.append(path)
    return sorted(files, key=lambda p: str(p.relative_to(root)).replace("\\", "/"))


def build_audit_package(root, *, commit: str | None = None,
                        tarball_sha256: str | None = None) -> dict:
    """Build a read-only, third-party audit package for the public tree.

    The package binds: (1) a per-file SHA-256 manifest over public text files,
    (2) an aggregate tree digest computed over the sorted manifest, (3) the
    public audit results, and (4) external anchors (full commit and downloaded
    tarball SHA-256) that are supplied by the verifier, not invented here.
    It stores no private content and never claims engineering validity.
    """
    root = Path(root)
    if not root.is_dir():
        return {
            "package_type": "PUBLIC_AUDIT_PACKAGE",
            "schema_version": AUDIT_SCHEMA_VERSION,
            "ok": False,
            "missing": [str(root)],
            "error_class": "ROOT_UNAVAILABLE",
            "review_status": REVIEW_STATUS,
            "engineering_validity": "NOT_JUDGED",
        }
    import hashlib as _hl
    files = _public_tree_files(root)
    entries = []
    for path in files:
        data = path.read_bytes()
        rel = str(path.relative_to(root)).replace("\\", "/")
        entries.append({"path": rel, "sha256": _hl.sha256(data).hexdigest(), "bytes": len(data)})
    canonical_manifest = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    tree_digest = _hl.sha256(canonical_manifest.encode("utf-8")).hexdigest()
    audit = run_public_audit(root)
    external_anchors = {
        "source_commit": commit or "NOT_DECLARED",
        "tarball_sha256": tarball_sha256 or "NOT_DECLARED",
        "commit_declared_by_verifier": bool(commit),
        "tarball_declared_by_verifier": bool(tarball_sha256),
    }
    ok = audit["ok"] and bool(entries)
    return {
        "package_type": "PUBLIC_AUDIT_PACKAGE",
        "schema_version": AUDIT_SCHEMA_VERSION,
        "ok": ok,
        "file_count": len(entries),
        "tree_digest": tree_digest,
        "tree_digest_algorithm": "SHA-256 over sorted per-file digest manifest",
        "files": entries,
        "external_anchors": external_anchors,
        "public_audit": audit,
        "review_status": REVIEW_STATUS,
        "engineering_validity": "NOT_JUDGED",
        "replay_match_produces_pass": False,
        "limitations": list(AUDIT_LIMITATIONS) + [
            "Tree digest binds the public file set only; it does not establish authorship or correctness.",
            "External anchors are declared by the verifier and are not independently confirmed by this package.",
        ],
    }
