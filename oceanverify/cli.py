from __future__ import annotations
import argparse, importlib, json, sys
from pathlib import Path
from .engine import validate_record, verify_evidence, compute_outcome, create_run_manifest, build_artifact_entry

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas" / "verification.schema.json"


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False)


def _load_json(path: str):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_callable(spec: str):
    if ":" not in spec:
        raise ValueError("adapter spec must be module:function")
    module_name, func_name = spec.split(":", 1)
    module = importlib.import_module(module_name)
    func = getattr(module, func_name)
    if not callable(func):
        raise ValueError("adapter target is not callable")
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


def _cmd_validate(args) -> int:
    record = _load_json(args.record)
    errors = validate_record(record, args.schema)
    if args.evidence_root:
        errors += verify_evidence(args.evidence_root, record.get("evidence", []))
    if errors:
        print("\n".join(f"ERROR: {e}" for e in errors))
        return 1
    print("VALID: record passes schema and V1.2 rule checks")
    return 0


def _cmd_demo_run(args) -> int:
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    sample = out / "demo-evidence.txt"
    sample.write_text("OceanVerify software demonstration only. Not physical validation.\n", encoding="utf-8")
    artifact = build_artifact_entry(out, sample.name)
    demo_record = json.loads((ROOT / "examples/demo/verification.json").read_text(encoding="utf-8"))
    decision = compute_outcome(demo_record, schema_path=str(SCHEMA))
    if decision["outcome"] != "PASS":
        print("ERROR: demo verdict is " + decision["outcome"] + "; refusing to emit PASS")
        return 1
    manifest = create_run_manifest(
        "OV-DEMO", "OV-DEMO-0001", "0123456789abcdef",
        {"total": 1, "passed": 1, "failed": 0, "blocked": 0},
        [artifact], decision["outcome"], decision=decision)
    (out / "run-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Created software-only demo manifest: {out / 'run-manifest.json'}")
    return 0


def _cmd_replay(args) -> int:
    from .replay import (capture_environment, compare_with_policy, create_replay_record,
                         execute_replay, validate_replay_package)
    package = _load_json(args.package)
    environment = _load_json(args.environment) if args.environment else capture_environment()
    adapter = _ReplayAdapter(_load_callable(args.adapter)) if args.adapter else None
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
    validate_replay_package(package)
    record = create_replay_record(package, result, comparison)
    print(_dump({"result": result, "comparison": comparison, "record": record}))
    return 0 if result["replay_status"] == "COMPLETED" else 1


def _cmd_verify_signature(args) -> int:
    from .signatures import verify_signature
    envelope = _load_json(args.envelope)
    key = bytes.fromhex(args.key_hex)
    payload = Path(args.payload).read_bytes() if args.payload else None
    policy = _load_json(args.policy) if args.policy else None
    result = verify_signature(envelope, key, payload=payload, trust_policy=policy)
    print(_dump(result))
    return 0 if result["status"] == "VALID" else 1


def _cmd_uncertainty(args) -> int:
    from .uncertainty import analyze_uncertainty, create_uncertainty_report
    record = _load_json(args.record)
    adapter = _UncertaintyAdapter(_load_callable(args.adapter)) if args.adapter else None
    result = analyze_uncertainty(adapter, record)
    report = create_uncertainty_report(result)
    print(_dump({"result": result, "report": report}))
    return 0 if result["analysis_status"] == "COMPLETED" else 1


def _cmd_convergence(args) -> int:
    from .convergence import (classify_convergence, compare_levels,
                              create_convergence_report)
    record = _load_json(args.record)
    policy = _load_json(args.policy)
    results = _load_json(args.results)
    comparison = compare_levels(results, policy)
    classification = classify_convergence(comparison)
    report = create_convergence_report(record, comparison, classification)
    print(_dump({"comparison": comparison, "classification": classification, "report": report}))
    return 0


def _cmd_cross_validate(args) -> int:
    from .cross_validation import (classify_agreement, compare_models,
                                   create_cross_validation_report)
    record = _load_json(args.record)
    model_a = _load_json(args.model_a)
    model_b = _load_json(args.model_b)
    comparison = compare_models(model_a, model_b, record["comparison_policy"])
    classification = classify_agreement(comparison)
    report = create_cross_validation_report(record, comparison, classification)
    print(_dump({"comparison": comparison, "classification": classification, "report": report}))
    return 0


def _cmd_dashboard_validate(args) -> int:
    from .dashboard import build_dashboard_record
    readings = _load_json(args.readings)
    record = build_dashboard_record(readings)
    print(_dump(record))
    return 0


def _cmd_manifest(args) -> int:
    from .manifest import create_evidence_manifest
    payload = _load_json(args.entries)
    manifest = create_evidence_manifest(payload["engine_version"], payload["entries"])
    print(_dump(manifest))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="oceanverify")
    sub = parser.add_subparsers(dest="command", required=True)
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

    args = parser.parse_args(argv)
    try:
        handlers = {
            "validate": _cmd_validate,
            "demo-run": _cmd_demo_run,
            "replay": _cmd_replay,
            "verify-signature": _cmd_verify_signature,
            "uncertainty": _cmd_uncertainty,
            "convergence": _cmd_convergence,
            "cross-validate": _cmd_cross_validate,
            "dashboard-validate": _cmd_dashboard_validate,
            "manifest": _cmd_manifest,
        }
        return handlers[args.command](args)
    except Exception as exc:
        print(_dump({
            "error": str(exc),
            "error_type": exc.__class__.__name__,
            "exit_code": 1,
        }))
        return 1


if __name__ == "__main__":
    sys.exit(main())
