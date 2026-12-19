"""OVE-15 convergence comparator and classifier (V1.2.6).

Deterministic ratio comparison of successive level differences for declared
public observables. Classifications are limited to CONVERGED, NOT_CONVERGED,
INSUFFICIENT_DATA, INCOMPARABLE and NOT_EVALUATED. Numerical convergence is a
property of the declared observable/rule pair only; it is not physical validity.
"""
from __future__ import annotations

import math

from .contract import ConvergenceContractError

CONVERGENCE_CLASSES = {
    "CONVERGED",
    "NOT_CONVERGED",
    "INSUFFICIENT_DATA",
    "INCOMPARABLE",
    "NOT_EVALUATED",
}
COMPARISON_STATUSES = {"COMPARED", "INSUFFICIENT_DATA", "INCOMPARABLE", "NOT_EVALUATED"}


def _validate_policy(policy: dict) -> None:
    if not isinstance(policy, dict):
        raise ConvergenceContractError("comparison policy must be an object")
    allowed = {"policy_version", "method", "max_difference_ratio"}
    if set(policy) != allowed:
        raise ConvergenceContractError(
            "comparison policy requires exactly " + ", ".join(sorted(allowed))
        )
    if policy["policy_version"] != "1.0":
        raise ConvergenceContractError("unsupported comparison policy_version")
    if policy["method"] != "OBSERVABLE_DIFFERENCE_RATIO":
        raise ConvergenceContractError("unsupported comparison policy method")
    threshold = policy["max_difference_ratio"]
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ConvergenceContractError("max_difference_ratio must be a number")
    if not math.isfinite(threshold) or threshold <= 0:
        raise ConvergenceContractError("max_difference_ratio must be finite and positive")


def compare_levels(results: list, policy: dict) -> dict:
    """Compare declared level results; returns a structured comparison object."""
    _validate_policy(policy)
    threshold = float(policy["max_difference_ratio"])
    base = {
        "comparison_status": "INCOMPARABLE",
        "level_order": [],
        "observables": {},
        "max_difference_ratio": threshold,
        "reason": "",
    }
    if not isinstance(results, list) or not results:
        base["comparison_status"] = "INSUFFICIENT_DATA"
        base["reason"] = "NO_RESULTS"
        return base

    ordered: list[str] = []
    by_obs: dict[str, dict[str, float]] = {}
    seen: set[tuple[str, str]] = set()
    for item in results:
        if not isinstance(item, dict) or set(item) != {"observable_id", "level_id", "value"}:
            base["reason"] = "MALFORMED_RESULT"
            return base
        obs, level, value = item["observable_id"], item["level_id"], item["value"]
        if not isinstance(obs, str) or not obs or not isinstance(level, str) or not level:
            base["reason"] = "MALFORMED_RESULT"
            return base
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            base["reason"] = "NON_FINITE_VALUE"
            return base
        key = (obs, level)
        if key in seen:
            base["reason"] = "DUPLICATE_ENTRY"
            return base
        seen.add(key)
        if level not in ordered:
            ordered.append(level)
        by_obs.setdefault(obs, {})[level] = float(value)

    level_set = set(ordered)
    for obs in sorted(by_obs):
        if set(by_obs[obs]) != level_set:
            base["level_order"] = list(ordered)
            base["reason"] = "INCONSISTENT_OBSERVABLE_LEVELS"
            return base
    if len(ordered) < 3:
        base["comparison_status"] = "INSUFFICIENT_DATA"
        base["level_order"] = list(ordered)
        base["reason"] = "FEWER_THAN_THREE_LEVELS"
        return base

    observables = {}
    for obs in sorted(by_obs):
        values = [by_obs[obs][level] for level in ordered]
        deltas = [abs(values[i + 1] - values[i]) for i in range(len(values) - 1)]
        ratios = []
        for i in range(1, len(deltas)):
            prev, cur = deltas[i - 1], deltas[i]
            if prev == 0.0:
                if cur == 0.0:
                    ratios.append(0.0)
                else:
                    base["level_order"] = list(ordered)
                    base["reason"] = "ZERO_REFERENCE_DELTA"
                    return base
            else:
                ratios.append(cur / prev)
        observables[obs] = {
            "deltas": deltas,
            "ratios": ratios,
            "max_ratio": max(ratios) if ratios else None,
        }
    base["comparison_status"] = "COMPARED"
    base["level_order"] = list(ordered)
    base["observables"] = observables
    base["reason"] = "OK"
    return base


def classify_convergence(result: dict) -> str:
    """Map a comparison result to one of the five convergence classes."""
    if not isinstance(result, dict):
        return "NOT_EVALUATED"
    status = result.get("comparison_status")
    if status in (None, "NOT_EVALUATED"):
        return "NOT_EVALUATED"
    if status == "INSUFFICIENT_DATA":
        return "INSUFFICIENT_DATA"
    if status == "INCOMPARABLE":
        return "INCOMPARABLE"
    if status != "COMPARED":
        return "NOT_EVALUATED"
    observables = result.get("observables")
    threshold = result.get("max_difference_ratio")
    if not isinstance(observables, dict) or not observables:
        return "INSUFFICIENT_DATA"
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        return "NOT_EVALUATED"
    for obs in observables.values():
        if not isinstance(obs, dict):
            return "INCOMPARABLE"
        max_ratio = obs.get("max_ratio")
        if max_ratio is None:
            return "INSUFFICIENT_DATA"
        if isinstance(max_ratio, bool) or not isinstance(max_ratio, (int, float)):
            return "INCOMPARABLE"
        if not math.isfinite(max_ratio):
            return "INCOMPARABLE"
        if max_ratio > threshold:
            return "NOT_CONVERGED"
    return "CONVERGED"
