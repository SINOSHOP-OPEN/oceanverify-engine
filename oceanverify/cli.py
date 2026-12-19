from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .engine import validate_record, verify_evidence, compute_outcome, create_run_manifest, build_artifact_entry

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas" / "verification.schema.json"

def main(argv=None):
    parser = argparse.ArgumentParser(prog="oceanverify")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("validate", help="validate a verification record")
    v.add_argument("record")
    v.add_argument("--schema", default=str(SCHEMA))
    v.add_argument("--evidence-root")
    d = sub.add_parser("demo-run", help="create a software-only example run manifest")
    d.add_argument("--output", default="build/demo-run")
    args = parser.parse_args(argv)
    if args.command == "validate":
        record_path = Path(args.record)
        record = json.loads(record_path.read_text(encoding="utf-8"))
        errors = validate_record(record, args.schema)
        if args.evidence_root:
            errors += verify_evidence(args.evidence_root, record.get("evidence", []))
        if errors:
            print("\\n".join(f"ERROR: {e}" for e in errors))
            return 1
        print("VALID: record passes schema and V1.2 rule checks")
        return 0
    if args.command == "demo-run":
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        sample = out / "demo-evidence.txt"
        sample.write_text("OceanVerify software demonstration only. Not physical validation.\\n", encoding="utf-8")
        artifact = build_artifact_entry(out, sample.name)
        # OVE-05: PASS must be produced by the single computed verdict entry.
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
    return 2

if __name__ == "__main__":
    sys.exit(main())
