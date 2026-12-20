"""OceanVerify V1.2 deterministic verification primitives."""
from __future__ import annotations
import hashlib, json
from pathlib import Path
from typing import Any
from .traceability import validate_traceability

EXECUTION_STATES = {"NOT_RUN", "QUEUED", "RUNNING", "COMPLETED"}
OUTCOMES = {"PASS", "FAIL", "BLOCKED", "REVIEW_REQUIRED", "NOT_APPLICABLE"}
E_LEVELS = {"E1", "E2", "E3", "E4", "E5"}
P_LEVELS = {"P1", "P2", "P3", "P4", "P5"}

def canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def validate_state(record: dict) -> list[str]:
    errors = []
    execution = record.get("execution_status")
    outcome = record.get("outcome")
    if execution not in EXECUTION_STATES:
        errors.append("invalid execution_status")
    if outcome not in OUTCOMES:
        errors.append("invalid outcome")
    summary = record.get("test_summary", {})
    # OVE-01: test-statistic consistency must hold for every record, not only PASS.
    total = summary.get("total")
    passed = summary.get("failed")
    blocked = summary.get("blocked")
    ok_count = summary.get("passed")
    if all(isinstance(x, int) for x in (total, ok_count, passed, blocked)):
        if total != ok_count + passed + blocked:
            errors.append("test_summary total != passed + failed + blocked")
    if outcome == "PASS":
        if execution != "COMPLETED":
            errors.append("PASS requires execution_status=COMPLETED")
        if passed != 0:
            errors.append("PASS requires zero failed tests")
        if blocked != 0:
            errors.append("PASS requires zero blocked tests")
        if not isinstance(total, int) or not isinstance(ok_count, int) or ok_count != total:
            errors.append("PASS requires passed == total")
        statuses = record.get("statuses", {})
        if statuses.get("evidence_status") != "COMPLETE":
            errors.append("PASS requires complete evidence")
        if statuses.get("test_status") != "PASS":
            errors.append("PASS requires test_status=PASS")
        if statuses.get("evidence_status") == "TAMPERED":
            errors.append("tampered evidence cannot PASS")
    return errors

def validate_ep_combination(record: dict) -> list[str]:
    errors = []
    e, p = record.get("e_level"), record.get("p_level")
    if e not in E_LEVELS: errors.append("invalid e_level")
    if p not in P_LEVELS: errors.append("invalid p_level")
    if e in {"E2", "E3", "E4"} and p not in {"P3", "P4", "P5"}:
        errors.append(f"{e} requires at least P3")
    if e == "E5" and p != "P5":
        errors.append("E5 requires P5")
    if e in {"E4", "E5"}:
        trace = record.get("traceability", {})
        for key in ("claim_ids", "requirement_ids", "model_ids", "test_ids", "evidence_ids"):
            if not trace.get(key):
                errors.append(f"{e} requires non-empty traceability.{key}")
    # OVE-02: maturity claims must be backed by the corresponding evidence *kind*.
    # Only evidence categories are checked here; no physical parameter is inspected.
    evidence_kinds = set(record.get("evidence_kinds", []))
    if e in {"E2", "E3", "E4", "E5"} and "convergence" not in evidence_kinds:
        errors.append(f"{e} requires convergence evidence")
    if e in {"E3", "E4", "E5"} and "physical_check" not in evidence_kinds:
        errors.append(f"{e} requires physical-check evidence")
    if e in {"E4", "E5"}:
        graph = record.get("traceability_graph")
        if not isinstance(graph, dict) or not graph.get("edges"):
            errors.append(f"{e} requires a directed traceability graph with edges")
    if e == "E5":
        review = record.get("independent_review")
        if not review or review.get("conclusion") != "ACCEPTED":
            errors.append("E5 requires accepted independent review")
        elif review.get("conflict_of_interest", True):
            errors.append("E5 reviewer must declare no conflict of interest")
        if review and review.get("review_type") not in (None, "R3"):
            errors.append("E5 requires R3 engineering review")
    return errors

def validate_record(record: dict, schema_path: str | Path | None = None) -> list[str]:
    errors = []
    if schema_path:
        try:
            import jsonschema
            schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
            validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
            errors.extend(f"schema: {e.message}" for e in validator.iter_errors(record))
        except ImportError:
            errors.append("jsonschema is required for schema validation; install oceanverify[dev]")
    errors.extend(validate_state(record))
    errors.extend(validate_ep_combination(record))
    return errors

def verify_evidence(base_dir: str | Path, evidence: list[dict]) -> list[str]:
    base = Path(base_dir).resolve()
    errors = []
    for item in evidence:
        rel = Path(item["path"])
        if rel.is_absolute() or ".." in rel.parts:
            errors.append(f"unsafe evidence path: {item['path']}")
            continue
        target = (base / rel).resolve()
        if base not in target.parents and target != base:
            errors.append(f"evidence path escapes base: {item['path']}")
            continue
        if not target.is_file():
            errors.append(f"evidence file missing: {item['path']}")
            continue
        actual = sha256_file(target)
        if actual.lower() != item["sha256"].lower():
            errors.append(f"evidence hash mismatch: {item['path']}")
        if target.stat().st_size != item["size_bytes"]:
            errors.append(f"evidence size mismatch: {item['path']}")
    return errors

def compute_outcome(record: dict, *, schema_path: str | Path | None = None,
                    evidence_root: str | Path | None = None) -> dict:
    """OVE-05 (V1.2.3): the single verdict entry point.

    Runs the full gate chain and returns an immutable decision object. No caller
    may supply a bare outcome string; PASS can only be produced here, from
    machine checks. The returned decision bundles every channel's result and a
    digest so the manifest can record it without endorsing it.
    """
    channels = {}
    channels["schema_and_rules"] = validate_record(record, schema_path)
    if evidence_root is not None:
        channels["evidence_integrity"] = verify_evidence(evidence_root, record.get("evidence", []))
    graph = record.get("traceability_graph")
    if graph is not None:
        channels["traceability"] = validate_traceability(graph)
    # verdict: any non-empty channel or a declared non-PASS outcome blocks PASS.
    blocking = {k: v for k, v in channels.items() if v}
    declared = record.get("outcome")
    if blocking:
        outcome = "BLOCKED"
    elif declared == "PASS":
        outcome = "PASS"
    else:
        outcome = declared if declared in OUTCOMES else "REVIEW_REQUIRED"
    decision = {
        "schema_version": "1.2.9", "outcome": outcome,
        "computed_by": "compute_outcome", "channels": channels,
        "blocking_channels": sorted(blocking),
    }
    decision["digest"] = sha256_bytes(canonical_json_bytes({
        "outcome": outcome, "channels": channels,
        "blocking_channels": decision["blocking_channels"],
    }))
    return decision


def create_run_manifest(project_id: str, run_id: str, source_commit: str,
                        test_summary: dict, artifacts: list[dict],
                        outcome: str, decision: dict | None = None) -> dict:
    """Create a run manifest. PASS is only recordable with a matching computed
    decision from compute_outcome(); the manifest records, never endorses.

    OVE-07: the ``outcome`` parameter is deprecated for new callers. Preferred
    path is to pass the decision from compute_outcome() and let the verdict be
    derived from it. Migration target: a future release will make ``decision``
    the sole verdict source. Kept here for backward compatibility of existing
    non-PASS records.
    """
    import platform
    from datetime import datetime, timezone
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {sorted(OUTCOMES)}")
    if outcome == "PASS":
        if not isinstance(decision, dict) or decision.get("computed_by") != "compute_outcome":
            raise ValueError("PASS requires a decision from compute_outcome()")
        if decision.get("outcome") != "PASS":
            raise ValueError("decision outcome disagrees with manifest outcome")
    return {
        "schema_version": "1.2.9", "run_id": run_id, "project_id": project_id,
        "source_commit": source_commit,
        "runtime": {"python_version": platform.python_version(), "platform": platform.platform()},
        "test_summary": test_summary, "execution_status": "COMPLETED",
        "outcome": outcome, "artifacts": artifacts,
        "decision": decision,
        "created_at_utc": datetime.now(timezone.utc).isoformat()
    }

def build_artifact_entry(base_dir: str | Path, path: str) -> dict:
    base = Path(base_dir).resolve()
    rel = Path(path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError("artifact path must be relative and cannot traverse parents")
    target = (base / rel).resolve()
    if base not in target.parents or not target.is_file():
        raise ValueError("artifact must be an existing file under base_dir")
    return {"path": rel.as_posix(), "sha256": sha256_file(target), "size_bytes": target.stat().st_size}
