"""OVE-13 deterministic replay runner (V1.2.5).

Runs a caller-supplied public adapter over a validated replay package in a
recorded environment. The adapter is an opaque object with an ``execute(inputs)``
method; no project model, parameter or control rule is imported or shipped here.

Failure semantics:
- missing/incomplete environment        -> BLOCKED (adapter not invoked)
- invalid package / modified input      -> BLOCKED (adapter not invoked)
- adapter exception                     -> BLOCKED (exception class name only)
- private field in adapter output       -> BLOCKED (output is discarded)
"""
from __future__ import annotations

import copy
import platform
import sys
from typing import Any

from .canonicalize import calculate_digest, canonicalize
from .contract import (
    HEX64,
    ReplayContractError,
    find_private_fields,
    validate_replay_package,
)

ZERO_DIGEST = "0" * 64
REQUIRED_ENVIRONMENT_KEYS = ("runtime", "platform")


def capture_environment() -> dict:
    """Capture a privacy-free replay environment descriptor."""
    try:
        import oceanverify

        engine_version = getattr(oceanverify, "__version__", "unknown")
    except Exception:  # pragma: no cover - defensive only
        engine_version = "unknown"
    return {
        "runtime": "python-" + platform.python_version(),
        "platform": sys.platform,
        "engine_version": engine_version,
    }


def _environment_error(environment: Any) -> str:
    if not isinstance(environment, dict):
        return "ENVIRONMENT_MISSING"
    for key in REQUIRED_ENVIRONMENT_KEYS:
        value = environment.get(key)
        if not isinstance(value, str) or not value.strip():
            return "ENVIRONMENT_MISSING"
    if find_private_fields(environment):
        return "ENVIRONMENT_PRIVATE_FIELD"
    return ""


def _safe_input_digest(package: Any) -> str:
    if isinstance(package, dict):
        value = package.get("input_digest")
        if isinstance(value, str) and HEX64.match(value):
            return value
    return ZERO_DIGEST


def _blocked(package: Any, environment: Any, reason: str, invoked: bool = False) -> dict:
    return {
        "replay_status": "BLOCKED",
        "input_digest": _safe_input_digest(package),
        "output_digest": "",
        "outputs": {},
        "environment": dict(environment) if isinstance(environment, dict) else {},
        "adapter_invoked": invoked,
        "reason": reason,
    }


def execute_replay(adapter: Any, package: dict, environment: dict) -> dict:
    """Execute one deterministic public replay; return a replay result dict.

    The caller keeps the original package and result; nothing in this module
    writes to disk or publishes anything.
    """
    env_reason = _environment_error(environment)
    if env_reason:
        return _blocked(package, environment, env_reason)

    try:
        validate_replay_package(package)
    except ReplayContractError as exc:
        message = str(exc)
        if "input_digest does not match" in message:
            return _blocked(package, environment, "INPUT_DIGEST_MISMATCH")
        if "private fields" in message:
            return _blocked(package, environment, "PRIVATE_FIELD_IN_PACKAGE")
        return _blocked(package, environment, "PACKAGE_INVALID")

    execute = getattr(adapter, "execute", None)
    if not callable(execute):
        return _blocked(package, environment, "ADAPTER_UNAVAILABLE")

    try:
        outputs = execute(copy.deepcopy(package["inputs"]))
    except Exception as exc:  # adapter internals are never echoed
        return _blocked(
            package,
            environment,
            "ADAPTER_EXCEPTION:" + exc.__class__.__name__,
            invoked=True,
        )

    if not isinstance(outputs, dict):
        return _blocked(package, environment, "OUTPUT_NOT_OBJECT", invoked=True)
    if find_private_fields(outputs):
        # Discard the whole output: never echo a private field into a result.
        return _blocked(package, environment, "PRIVATE_FIELD_IN_OUTPUT", invoked=True)
    try:
        output_digest = calculate_digest(canonicalize(outputs))
    except ValueError:
        return _blocked(package, environment, "OUTPUT_NOT_CANONICAL", invoked=True)

    return {
        "replay_status": "COMPLETED",
        "input_digest": package["input_digest"],
        "output_digest": output_digest,
        "outputs": copy.deepcopy(outputs),
        "environment": dict(environment),
        "adapter_invoked": True,
        "reason": "OK",
    }
