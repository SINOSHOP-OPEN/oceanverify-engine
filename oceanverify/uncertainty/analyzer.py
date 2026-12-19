"""OVE-14 uncertainty analyzer (V1.2.6).

The caller supplies a public adapter with an ``analyze(record)`` method. The
analyzer never invents numbers: missing or malformed adapter output yields
BLOCKED with an empty summary, and undeclared correlation yields NOT_EVALUATED.
Only whitelisted summary keys are copied into the result.
"""
from __future__ import annotations

from ..replay.contract import find_private_fields
from .contract import (
    FORBIDDEN_KEYS,
    UncertaintyContractError,
    validate_uncertainty,
)

ANALYSIS_STATUSES = {"COMPLETED", "BLOCKED", "NOT_EVALUATED"}
ALLOWED_SUMMARY_KEYS = {
    "lower_bound",
    "upper_bound",
    "nominal",
    "interval_width",
    "sample_count",
    "sensitivity_rank",
    "scenario_labels",
    "scenario_deltas",
    "conclusion",
}
FORBIDDEN_SUMMARY_PATTERNS = ("private_", "internal_", "secret_", "control_law",
                              "calibration", "model_param", "real_param", "geometry")


def _summary_forbidden(value, path="$"):
    hits = []
    if isinstance(value, dict):
        for key, item in value.items():
            low = str(key).strip().lower()
            if low in FORBIDDEN_KEYS or any(p in low for p in FORBIDDEN_SUMMARY_PATTERNS):
                hits.append(path + "." + str(key))
            hits.extend(_summary_forbidden(item, path + "." + str(key)))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            hits.extend(_summary_forbidden(item, path + "[" + str(index) + "]"))
    elif isinstance(value, str):
        if "\\" in value or ".." in value or len(value) > 256:
            hits.append(path)
    return hits


def _filter_summary(raw):
    """Recursive whitelist filter over adapter summary output."""
    summary = {}
    for key in sorted(ALLOWED_SUMMARY_KEYS):
        if key not in raw:
            continue
        value = raw[key]
        if isinstance(value, (int, float, str, bool)) or value is None:
            if isinstance(value, str) and (len(value) > 256 or "\\" in value or ".." in value):
                continue
            summary[key] = value
        elif isinstance(value, list) and all(
            isinstance(x, (int, float, str, bool)) for x in value
        ):
            summary[key] = list(value)
        elif isinstance(value, dict):
            nested = {}
            for nk, nv in value.items():
                if isinstance(nk, str) and len(nk) <= 64 and isinstance(nv, (int, float, str, bool)):
                    if "\\" not in nk and ".." not in nk:
                        nested[nk] = nv
            summary[key] = nested
    return summary


def _base(record, status, reason):
    return {
        "analysis_id": record.get("analysis_id", "") if isinstance(record, dict) else "",
        "method_id": record.get("method_id", "") if isinstance(record, dict) else "",
        "analysis_status": status,
        "summary": {},
        "reason": reason,
        "adapter_invoked": False,
        "correlation_policy": dict(record.get("correlation_policy", {}))
        if isinstance(record, dict) and isinstance(record.get("correlation_policy"), dict) else {},
        "limitations": list(record.get("limitations", []))
        if isinstance(record, dict) and isinstance(record.get("limitations"), list) else [],
        "review_status": "NOT_REVIEWED",
        "verification_scope": "PUBLIC_METHOD_ANALYSIS",
    }


def analyze_uncertainty(adapter, record: dict) -> dict:
    """Run public uncertainty analysis under declared assumptions."""
    try:
        validate_uncertainty(record)
    except UncertaintyContractError as exc:
        message = str(exc)
        reason = "CORRELATION_NOT_DECLARED" if "correlation_policy" in message else "INVALID_RECORD"
        return _base(record, "BLOCKED", reason)

    if record["correlation_policy"]["mode"] == "NOT_DECLARED":
        result = _base(record, "NOT_EVALUATED", "CORRELATION_NOT_DECLARED")
        return result

    analyze = getattr(adapter, "analyze", None)
    if not callable(analyze):
        return _base(record, "BLOCKED", "ADAPTER_UNAVAILABLE")

    try:
        raw = analyze(record)
    except Exception as exc:
        result = _base(record, "BLOCKED", "ADAPTER_EXCEPTION:" + exc.__class__.__name__)
        result["adapter_invoked"] = True
        return result

    if not isinstance(raw, dict):
        result = _base(record, "BLOCKED", "OUTPUT_NOT_OBJECT")
        result["adapter_invoked"] = True
        return result
    if find_private_fields(raw) or _summary_forbidden(raw):
        result = _base(record, "BLOCKED", "PRIVATE_FIELD_IN_OUTPUT")
        result["adapter_invoked"] = True
        return result

    result = _base(record, "COMPLETED", "OK")
    result["summary"] = _filter_summary(raw)
    result["adapter_invoked"] = True
    return result


def validate_uncertainty_result(result: dict) -> None:
    if not isinstance(result, dict):
        raise UncertaintyContractError("uncertainty result must be an object")
    if result.get("analysis_status") not in ANALYSIS_STATUSES:
        raise UncertaintyContractError("invalid analysis_status")
    if result.get("review_status") != "NOT_REVIEWED":
        raise UncertaintyContractError("analysis result review_status must be NOT_REVIEWED")
    if find_private_fields(result):
        raise UncertaintyContractError("uncertainty result contains private fields")
    summary = result.get("summary")
    if not isinstance(summary, dict):
        raise UncertaintyContractError("summary must be an object")
    extra = sorted(set(summary) - ALLOWED_SUMMARY_KEYS)
    if extra:
        raise UncertaintyContractError("summary has non-whitelisted keys: " + ", ".join(extra))
    if _summary_forbidden(result):
        raise UncertaintyContractError("uncertainty result contains forbidden content")
    if "outcome" in result or result.get("analysis_status") == "PASS":
        raise UncertaintyContractError("uncertainty result must not carry a PASS verdict")

