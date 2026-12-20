"""OceanVerify CLI (V1.2.9) — one JSON envelope for every subcommand.

Each invocation prints exactly one JSON object with the fields
``cli_schema_version, command, ok, exit_code, error_class, error_detail,
missing, result``. Missing data is reported as an empty result or an explicit
``missing`` list; no placeholder success is printed.

Exit codes:
0  command completed with an ok domain status
1  domain status not ok (INVALID signature, BLOCKED replay, validation errors, audit failed)
2  contract, input or usage error (error class names the category)
3  audit incomplete: no failed check but at least one check NOT_AVAILABLE

``error_detail`` is sanitized: absolute filesystem paths are replaced by
``<redacted-path>`` and no environment variable value is ever echoed. Only the
single JSON envelope is written to stdout; diagnostics go to stderr.
"""
from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
from pathlib import Path

CLI_SCHEMA_VERSION = "1.0"
EXIT_OK = 0
EXIT_DOMAIN_STATUS_NOT_OK = 1
EXIT_CONTRACT_ERROR = 2
EXIT_AUDIT_INCOMPLETE = 3
ENVELOPE_FIELDS = (
    "cli_schema_version",
    "command",
    "ok",
    "exit_code",
    "error_class",
    "error_detail",
    "missing",
    "result",
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas" / "verification.schema.json"


class CLIUsageError(ValueError):
    """Raised when command-line arguments are invalid."""


class CLIInputError(ValueError):
    """Raised when a referenced input file is unavailable or not valid JSON."""

    def __init__(self, message: str, missing=()):
        super().__init__(message)
        self.missing = list(missing)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CLIUsageError(message)


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False)


_PATH_PATTERNS = (
    re.compile(r"[A-Za-z]:\\[^\s\"';,)]*"),
    re.compile(r"(?<![A-Za-z0-9_.-])/(?:[^\s\"';,()]+/)*[^\s\"';,()]*"),
)


def sanitize_detail(text) -> str:
    """Redact absolute filesystem paths and secret-looking values from details."""
    if text is None:
        return None
    out = str(text)
    for pat in _PATH_PATTERNS:
        out = pat.sub("<redacted-path>", out)
    out = re.sub(r"\b[0-9a-fA-F]{32,}\b", "<redacted-hex>", out)
    return out


def _envelope(command, ok, exit_code, error_class, error_detail, missing, result):
    return {
        "cli_schema_version": CLI_SCHEMA_VERSION,
        "command": command,
        "ok": bool(ok),
        "exit_code": int(exit_code),
        "error_class": error_class,
        "error_detail": error_detail,
        "missing": list(missing),
        "result": result,
    }


class _Outcome:
    def __init__(self, result, ok=True, error_class=None, detail=None,
                 exit_code=EXIT_OK, missing=()):
        self.result = result
        self.ok = ok
        self.error_class = error_class
        self.detail = detail
        self.exit_code = exit_code
        self.missing = list(missing)


def _ok(result) -> _Outcome:
    return _Outcome(result, ok=True, exit_code=EXIT_OK)


def _domain_not_ok(result, detail) -> _Outcome:
    return _Outcome(result, ok=False, error_class="DOMAIN_STATUS_NOT_OK",
                    detail=str(detail), exit_code=EXIT_DOMAIN_STATUS_NOT_OK)


def _load_json(path: str):
    p = Path(path)
    if not p.is_file():
        raise CLIInputError("input file unavailable: " + str(path), missing=[str(path)])
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise CLIInputError("input is not valid JSON: " + str(path) + " (" + exc.__class__.__name__ + ")",
                            missing=[str(path)]) from exc


def _load_callable(spec: str):
    if ":" not in spec:
        raise CLIUsageError("adapter spec must be module:function")
    module_name, func_name = spec.split(":", 1)
    module = importlib.import_module(module_name)
    func = getattr(module, func_name)
    if not callable(func):
        raise CLIUsageError("adapter target is not callable")
    return func


class _ReplayAdapter:
    def __init__(self, func):
        self._func = func

    def execute(self, inputs):
        return self._func(inputs)


class _UncertaintyAdapter:
    def __init__(self, func):
        self._func = func

    def analyze(self, record):
        return self._func(record)


def _cmd_validate(args) -> _Outcome:
    from .engine import validate_record, verify_evidence
    record = _load_json(args.record)
    errors = validate_record(record, args.schema)
    if args.evidence_root:
        errors += verify_evidence(args.evidence_root, record.get("evidence", []))
    result = {"valid": not errors, "errors": errors}
    if errors:
        return _Outcome(result, ok=False, error_class="DOMAIN_STATUS_NOT_OK",
                        detail="; ".join(errors[:3]), exit_code=EXIT_DOMAIN_STATUS_NOT_OK)
    return _ok(result)


def _cmd_demo_run(args) -> _Outcome:
    from .engine import (build_artifact_entry, compute_outcome, create_run_manifest)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    sample = out / "demo-evidence.txt"
    sample.write_text("OceanVerify software demonstration only. Not physical validation.\n", encoding="utf-8")
    artifact = build_artifact_entry(out, sample.name)
    demo_record = json.loads((ROOT / "examples/demo/verification.json").read_text(encoding="utf-8"))
    decision = compute_outcome(demo_record, schema_path=str(SCHEMA))
    if decision["outcome"] != "PASS":
        return _domain_not_ok(
            {"manifest_written": False, "outcome": decision["outcome"]},
            "demo verdict is " + decision["outcome"] + "; refusing to emit PASS",
        )
    manifest = create_run_manifest(
        "OV-DEMO", "OV-DEMO-0001", "0123456789abcdef",
        {"total": 1, "passed": 1, "failed": 0, "blocked": 0},
        [artifact], decision["outcome"], decision=decision)
    target = out / "run-manifest.json"
    target.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return _ok({
        "manifest_path": str(target),
        "outcome": decision["outcome"],
        "verification_scope": "SOFTWARE_DEMONSTRATION_ONLY",
    })


def _cmd_replay(args) -> _Outcome:
    from .replay import (capture_environment, compare_with_policy, create_replay_record,
                         execute_replay, validate_replay_package)
    package = _load_json(args.package)
    environment = _load_json(args.environment) if args.environment else capture_environment()
    adapter = _ReplayAdapter(_load_callable(args.adapter)) if args.adapter else None
    validate_replay_package(package)
    result = execute_replay(adapter, package, environment)
    if result["replay_status"] == "COMPLETED":
        policy = _load_json(args.policy) if args.policy else {"policy_version": "1.0", "mode": "EXACT"}
        comparison = compare_with_policy(package["expected_outputs"], result["outputs"], policy)
    else:
        comparison = {
            "comparison": "NOT_COMPARABLE", "mode": "EXACT", "fields": [],
            "original_digest": "", "replayed_digest": "", "differing_keys": [],
            "reason": result["reason"],
        }
    record = create_replay_record(package, result, comparison)
    out = {"result": result, "comparison": comparison, "record": record}
    if result["replay_status"] != "COMPLETED":
        return _domain_not_ok(out, "replay_status=" + str(result["replay_status"]))
    return _ok(out)


def _cmd_verify_signature(args) -> _Outcome:
    from .signatures import verify_signature
    envelope = _load_json(args.envelope)
    key = bytes.fromhex(args.key_hex)
    payload = Path(args.payload).read_bytes() if args.payload else None
    policy = _load_json(args.policy) if args.policy else None
    result = verify_signature(envelope, key, payload=payload, trust_policy=policy)
    if result["status"] != "VALID":
        return _domain_not_ok(result, result.get("reason", "SIGNATURE_NOT_VALID"))
    return _ok(result)


def _cmd_uncertainty(args) -> _Outcome:
    from .uncertainty import analyze_uncertainty, create_uncertainty_report
    record = _load_json(args.record)
    adapter = _UncertaintyAdapter(_load_callable(args.adapter)) if args.adapter else None
    result = analyze_uncertainty(adapter, record)
    report = create_uncertainty_report(result)
    out = {"result": result, "report": report}
    if result["analysis_status"] != "COMPLETED":
        return _domain_not_ok(out, "analysis_status=" + str(result["analysis_status"]))
    return _ok(out)


def _cmd_convergence(args) -> _Outcome:
    from .convergence import classify_convergence, compare_levels, create_convergence_report
    record = _load_json(args.record)
    policy = _load_json(args.policy)
    results = _load_json(args.results)
    comparison = compare_levels(results, policy)
    classification = classify_convergence(comparison)
    report = create_convergence_report(record, comparison, classification)
    return _ok({"comparison": comparison, "classification": classification, "report": report})


def _cmd_cross_validate(args) -> _Outcome:
    from .cross_validation import classify_agreement, compare_models, create_cross_validation_report
    record = _load_json(args.record)
    model_a = _load_json(args.model_a)
    model_b = _load_json(args.model_b)
    comparison = compare_models(model_a, model_b, record["comparison_policy"])
    classification = classify_agreement(comparison)
    report = create_cross_validation_report(record, comparison, classification)
    return _ok({"comparison": comparison, "classification": classification, "report": report})


def _cmd_dashboard_validate(args) -> _Outcome:
    from .dashboard import build_dashboard_record
    readings = _load_json(args.readings)
    record = build_dashboard_record(readings)
    return _ok(record)


def _cmd_manifest(args) -> _Outcome:
    from .manifest import create_evidence_manifest
    payload = _load_json(args.entries)
    required = ["engine_version", "source_commit", "entries"]
    if not isinstance(payload, dict) or any(k not in payload for k in required):
        missing = [k for k in required if not isinstance(payload, dict) or k not in payload]
        raise CLIInputError("manifest input requires " + ", ".join(required), missing=missing)
    kwargs = {}
    if "source_repository" in payload:
        kwargs["source_repository"] = payload["source_repository"]
    if "trust_policy_version" in payload:
        kwargs["trust_policy_version"] = payload["trust_policy_version"]
    manifest = create_evidence_manifest(payload["engine_version"], payload["entries"],
                                        source_commit=payload["source_commit"], **kwargs)
    return _ok(manifest)


def _cmd_audit(args) -> _Outcome:
    from .audit import AUDIT_FAIL, NOT_AVAILABLE, run_public_audit
    report = run_public_audit(Path(args.root))
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_dump(report) + "\n", encoding="utf-8")
    summary = report["summary"]
    if summary["failed"] > 0:
        return _Outcome(report, ok=False, error_class="AUDIT_FAILED",
                        detail="failed checks: " + ", ".join(
                            c["check_id"] for c in report["checks"] if c["status"] == AUDIT_FAIL),
                        exit_code=EXIT_DOMAIN_STATUS_NOT_OK)
    if summary["not_available"] > 0:
        missing = [c["check_id"] for c in report["checks"] if c["status"] == NOT_AVAILABLE]
        return _Outcome(report, ok=False, error_class="AUDIT_INCOMPLETE",
                        detail="checks not available: " + ", ".join(missing),
                        exit_code=EXIT_AUDIT_INCOMPLETE, missing=missing)
    return _ok(report)


def _cmd_audit_package(args) -> _Outcome:
    from .audit import build_audit_package
    package = build_audit_package(
        Path(args.root), commit=args.commit, tarball_sha256=args.tarball_sha256,
    )
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_dump(package) + "\n", encoding="utf-8")
    if not package["ok"]:
        return _domain_not_ok(package, "public audit checks not all AUDIT_PASS")
    return _ok(package)


_HANDLERS = {
    "validate": _cmd_validate,
    "demo-run": _cmd_demo_run,
    "replay": _cmd_replay,
    "verify-signature": _cmd_verify_signature,
    "uncertainty": _cmd_uncertainty,
    "convergence": _cmd_convergence,
    "cross-validate": _cmd_cross_validate,
    "dashboard-validate": _cmd_dashboard_validate,
    "manifest": _cmd_manifest,
    "audit": _cmd_audit,
    "audit-package": _cmd_audit_package,
}


def _build_parser():
    parser = _Parser(prog="oceanverify")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    v = sub.add_parser("validate", help="validate a verification record")
    v.add_argument("record")
    v.add_argument("--schema", default=str(SCHEMA))
    v.add_argument("--evidence-root")
    d = sub.add_parser("demo-run", help="create a software-only example run manifest")
    d.add_argument("--output", default="build/demo-run")

    r = sub.add_parser("replay", help="run a public replay package and emit a replay record")
    r.add_argument("--package", required=True)
    r.add_argument("--environment")
    r.add_argument("--policy")
    r.add_argument("--adapter", help="module:function returning public outputs from inputs")

    vs = sub.add_parser("verify-signature", help="verify a signature envelope")
    vs.add_argument("--envelope", required=True)
    vs.add_argument("--key-hex", required=True)
    vs.add_argument("--payload")
    vs.add_argument("--policy")

    un = sub.add_parser("uncertainty", help="run public uncertainty analysis and report")
    un.add_argument("--record", required=True)
    un.add_argument("--adapter", help="module:function accepting a record and returning summary")

    cv = sub.add_parser("convergence", help="compare declared levels and emit a convergence report")
    cv.add_argument("--record", required=True)
    cv.add_argument("--results", required=True)
    cv.add_argument("--policy", required=True)

    xv = sub.add_parser("cross-validate", help="compare two public model summaries")
    xv.add_argument("--record", required=True)
    xv.add_argument("--model-a", required=True)
    xv.add_argument("--model-b", required=True)

    db = sub.add_parser("dashboard-validate", help="build and validate a dashboard whitelist record")
    db.add_argument("--readings", required=True)

    mf = sub.add_parser("manifest", help="create an evidence manifest linking module results")
    mf.add_argument("--entries", required=True)

    au = sub.add_parser("audit", help="run public repository audit checks R6-01..R6-05")
    au.add_argument("--root", default=".")
    au.add_argument("--output", help="optional path to write the audit report JSON")

    ap = sub.add_parser("audit-package", help="build a third-party read-only audit package")
    ap.add_argument("--root", default=".")
    ap.add_argument("--commit", help="full 40-hex commit SHA being audited (optional)")
    ap.add_argument("--tarball-sha256", help="SHA-256 of the downloaded source archive (optional)")
    ap.add_argument("--output", help="optional path to write the audit package JSON")
    return parser


def dispatch(argv=None):
    """Run one CLI invocation and return (envelope, exit_code)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except CLIUsageError as exc:
        env = _envelope("unknown", False, EXIT_CONTRACT_ERROR, "USAGE_ERROR",
                        sanitize_detail(exc), [], None)
        return env, EXIT_CONTRACT_ERROR
    command = args.command
    try:
        outcome = _HANDLERS[command](args)
    except CLIInputError as exc:
        env = _envelope(command, False, EXIT_CONTRACT_ERROR, "INPUT_UNAVAILABLE",
                        sanitize_detail(exc), [sanitize_detail(m) for m in exc.missing], None)
        return env, EXIT_CONTRACT_ERROR
    except ValueError as exc:
        env = _envelope(command, False, EXIT_CONTRACT_ERROR, "CONTRACT_ERROR",
                        sanitize_detail(exc.__class__.__name__ + ": " + str(exc)), [], None)
        return env, EXIT_CONTRACT_ERROR
    except FileNotFoundError as exc:
        env = _envelope(command, False, EXIT_CONTRACT_ERROR, "INPUT_UNAVAILABLE",
                        sanitize_detail(exc), [sanitize_detail(str(exc.filename or ""))], None)
        return env, EXIT_CONTRACT_ERROR
    except Exception as exc:
        # Never leak internals: only the exception class name is reported.
        env = _envelope(command, False, EXIT_CONTRACT_ERROR, "INTERNAL_ERROR",
                        "INTERNAL_ERROR:" + exc.__class__.__name__, [], None)
        return env, EXIT_CONTRACT_ERROR
    env = _envelope(command, outcome.ok, outcome.exit_code, outcome.error_class,
                    None if outcome.ok else sanitize_detail(outcome.detail),
                    [sanitize_detail(m) for m in outcome.missing], outcome.result)
    return env, outcome.exit_code


def main(argv=None):
    try:
        env, code = dispatch(argv)
    except SystemExit as exc:  # --help
        return int(exc.code or 0)
    print(_dump(env))
    return int(code)


if __name__ == "__main__":
    sys.exit(main())
