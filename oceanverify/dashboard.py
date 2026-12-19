"""OVE-18 automated dashboard record builder (V1.2.6) — strict whitelist.

The dashboard may read only the fixed field list below. Missing data is shown
as NOT_AVAILABLE and is never fabricated. Unknown keys are dropped, private or
path-like values are replaced by NOT_AVAILABLE, and the dashboard never emits
an engineering PASS verdict of its own.
"""
from __future__ import annotations

import math

NOT_AVAILABLE = "NOT_AVAILABLE"
ALLOWED_FIELDS = (
    "VERSION",
    "source_commit",
    "ci_status",
    "test_summary",
    "gate_summary",
    "schema_version",
    "traceability_summary",
    "evidence_id",
    "artifact_sha256",
    "signature_status",
    "replay_status",
    "review_status",
    "verification_scope",
    "checked_at",
)
NESTED_ALLOWED = {
    "test_summary": ("total", "passed", "failed", "blocked"),
    "gate_summary": ("status", "passed", "total"),
    "traceability_summary": ("claims", "requirements", "models", "tests",
                             "evidence", "runs", "reviews", "status"),
}
BOUNDARY = (
    "Dashboard readings are declarations from public sources, not engineering conclusions. "
    "Private model inputs/outputs, engineering parameters, calibration values, control rules, "
    "internal paths, keys, raw logs, internal workflow states and unmeasured statistics are excluded."
)


class DashboardContractError(ValueError):
    """Raised when a dashboard record violates the whitelist contract."""


def _clean_scalar(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return NOT_AVAILABLE
        return value
    if isinstance(value, str):
        if not value or len(value) > 128 or "\n" in value or "\r" in value:
            return NOT_AVAILABLE
        if "\\" in value or ".." in value:
            return NOT_AVAILABLE
        low = value.lower()
        if any(token in low for token in ("private_", "internal_", "secret", "password", "api_key")):
            return NOT_AVAILABLE
        return value
    return NOT_AVAILABLE


def _clean_value(field, value):
    if value is None:
        return NOT_AVAILABLE
    if field in NESTED_ALLOWED:
        if not isinstance(value, dict):
            return NOT_AVAILABLE
        cleaned = {}
        for key in NESTED_ALLOWED[field]:
            if key in value and value[key] is not None:
                item = _clean_scalar(value[key])
                if item is not NOT_AVAILABLE:
                    cleaned[key] = item
        return cleaned
    if isinstance(value, (dict, list, tuple)):
        return NOT_AVAILABLE
    return _clean_scalar(value)


def build_dashboard_record(readings: dict) -> dict:
    """Build a dashboard record from public readings; unknown keys are dropped."""
    source = readings if isinstance(readings, dict) else {}
    record = {}
    for field in ALLOWED_FIELDS:
        record[field] = _clean_value(field, source.get(field))
    validate_dashboard_record(record)
    return record


def validate_dashboard_record(record: dict) -> None:
    if not isinstance(record, dict):
        raise DashboardContractError("dashboard record must be an object")
    if set(record) != set(ALLOWED_FIELDS):
        missing = sorted(set(ALLOWED_FIELDS) - set(record))
        extra = sorted(set(record) - set(ALLOWED_FIELDS))
        raise DashboardContractError(
            "dashboard record fields mismatch; missing=" + ",".join(missing)
            + " extra=" + ",".join(extra)
        )
    for field in ALLOWED_FIELDS:
        value = record[field]
        if value == NOT_AVAILABLE:
            continue
        if field in NESTED_ALLOWED:
            if not isinstance(value, dict) or set(value) - set(NESTED_ALLOWED[field]):
                raise DashboardContractError(
                    field + " contains non-whitelisted keys"
                )
            continue
        if isinstance(value, (dict, list, tuple)) or value is None:
            raise DashboardContractError(field + " must be a scalar or NOT_AVAILABLE")
        if isinstance(value, float) and not math.isfinite(value):
            raise DashboardContractError(field + " must be finite")
