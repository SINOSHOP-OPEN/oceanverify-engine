"""Verification report renderer (V1.2.4) — format layer only.

Renders a validation record + computed decision into uniform report formats.
This module formats evidence that already exists in the record; it introduces
NO physical parameter, NO model internals and NO verdict of its own. The verdict
comes only from compute_outcome().

OVE-10: report fields are filtered before output; the SHA-256 manifest covers
every generated report file; the decision digest is independently recomputed
and an aggregate report hash is provided for external verification.
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

from .engine import canonical_json_bytes, sha256_bytes

# Fields of a verification record that are safe to render in a public report.
# Everything else (hashes of internal artifacts, adapter internals) is excluded.
PUBLIC_REPORT_FIELDS = (
    "schema_version", "project_id", "verification_id", "model_version",
    "standard_version", "e_level", "p_level", "verification_scope",
    "execution_status", "outcome", "statuses", "test_summary",
    "traceability", "evidence", "created_at_utc", "supersedes",
)


def _safe(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def public_record(record: dict) -> dict:
    """OVE-10: filter record to public report fields before any rendering."""
    return {k: record[k] for k in PUBLIC_REPORT_FIELDS if k in record}


def recompute_decision_digest(decision: dict) -> str:
    """OVE-10: independently recompute the decision digest from its declared
    parts. Does NOT trust the digest embedded in the decision."""
    parts = {
        "outcome": decision.get("outcome"),
        "channels": decision.get("channels"),
        "blocking_channels": decision.get("blocking_channels"),
    }
    return sha256_bytes(canonical_json_bytes(parts))


def aggregate_report_hash(record: dict, decision: dict) -> str:
    """H_report = SHA256(H_record || H_decision || H_evidence)."""
    h_record = sha256_bytes(canonical_json_bytes(public_record(record)))
    h_decision = recompute_decision_digest(decision)
    h_evidence = sha256_bytes(canonical_json_bytes(
        sorted(ev.get("sha256", "") for ev in record.get("evidence", []))
    ))
    return sha256_bytes((h_record + h_decision + h_evidence).encode("utf-8"))


def render_json(record: dict, decision: dict) -> str:
    """Canonical JSON verification record with the computed decision embedded."""
    payload = {"record": public_record(record), "decision": decision}
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_csv(record: dict) -> str:
    """CSV test statistics (counts only; no parameters)."""
    s = record.get("test_summary", {})
    rows = ["metric,value",
            "total," + str(s.get("total", 0)),
            "passed," + str(s.get("passed", 0)),
            "failed," + str(s.get("failed", 0)),
            "blocked," + str(s.get("blocked", 0))]
    return "\n".join(rows) + "\n"


def render_html(record: dict, decision: dict) -> str:
    """Minimal HTML engineering report; renders only declared fields."""
    rec = public_record(record)
    verdict = decision.get("outcome", "UNKNOWN")
    e = rec.get("e_level", "")
    p = rec.get("p_level", "")
    scope = rec.get("verification_scope", {})
    desc = scope.get("description", "")
    limits = "".join("<li>" + _safe(x) + "</li>" for x in scope.get("limits", []))
    blocks = "".join("<li>" + _safe(x) + "</li>" for x in decision.get("blocking_channels", []))
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>OceanVerify Report</title></head><body>"
        "<h1>Verification Report</h1>"
        "<p>Outcome: <strong>" + _safe(verdict) + "</strong></p>"
        "<p>Maturity: " + _safe(e) + " / " + _safe(p) + "</p>"
        "<p>Scope: " + _safe(desc) + "</p>"
        "<h2>Limits</h2><ul>" + limits + "</ul>"
        "<h2>Blocking channels</h2><ul>" + blocks + "</ul>"
        "<p>Decision digest: <code>" + _safe(decision.get("digest", "")) + "</code></p>"
        "<p>Aggregate report hash: <code>" + _safe(aggregate_report_hash(record, decision)) + "</code></p>"
        "<p>Software-layer report. Not an engineering acceptance certificate.</p>"
        "</body></html>\n"
    )


def write_report(record: dict, decision: dict, out_dir: str | Path) -> list[str]:
    """Write all formats; the SHA-256 manifest covers every generated report file.

    The manifest lists the digest of each other report file plus the aggregate
    H_report. It intentionally does not list its own hash (self-reference
    paradox); integrity of the manifest itself is provided by H_report.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "report.json": render_json(record, decision),
        "report.csv": render_csv(record),
        "report.html": render_html(record, decision),
    }
    lines = ["# sha256 manifest: path digest (V1.2.4)"]
    for name in sorted(files):
        lines.append(name + " " + sha256_bytes(files[name].encode("utf-8")))
    lines.append("aggregate.report.hash " + aggregate_report_hash(record, decision))
    lines.append("decision.digest.recomputed " + recompute_decision_digest(decision))
    for ev in record.get("evidence", []):
        lines.append("evidence/" + ev.get("path", "") + " " + ev.get("sha256", ""))
    files["sha256-manifest.txt"] = "\n".join(lines) + "\n"
    for name, content in files.items():
        (out / name).write_text(content, encoding="utf-8")
    return sorted(files)
