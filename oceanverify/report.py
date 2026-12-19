"""Verification report renderer (V1.2.3) — format layer only.

Renders a validation record + computed decision into uniform report formats.
This module formats evidence that already exists in the record; it introduces
NO physical parameter, NO model internals and NO verdict of its own. The verdict
comes only from compute_outcome().
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

from .engine import canonical_json_bytes, sha256_bytes


def _safe(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_json(record: dict, decision: dict) -> str:
    """Canonical JSON verification record with the computed decision embedded."""
    payload = {"record": record, "decision": decision}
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


def render_sha256_manifest(record: dict, decision: dict) -> str:
    """SHA-256 manifest of the canonical record and the decision digest."""
    lines = ["# sha256  manifest: path digest",
             "verification.json " + sha256_bytes(canonical_json_bytes(record)),
             "decision.digest " + decision.get("digest", "")]
    for ev in record.get("evidence", []):
        lines.append("evidence/" + ev.get("path", "") + " " + ev.get("sha256", ""))
    return "\n".join(lines) + "\n"


def render_html(record: dict, decision: dict) -> str:
    """Minimal HTML engineering report; renders only declared fields."""
    verdict = decision.get("outcome", "UNKNOWN")
    e = record.get("e_level", "")
    p = record.get("p_level", "")
    scope = record.get("verification_scope", {})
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
        "<p>Software-layer report. Not an engineering acceptance certificate.</p>"
        "</body></html>\n"
    )


def write_report(record: dict, decision: dict, out_dir: str | Path) -> list[str]:
    """Write all four formats; returns written relative paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "report.json": render_json(record, decision),
        "report.csv": render_csv(record),
        "sha256-manifest.txt": render_sha256_manifest(record, decision),
        "report.html": render_html(record, decision),
    }
    for name, content in files.items():
        (out / name).write_text(content, encoding="utf-8")
    return sorted(files)
