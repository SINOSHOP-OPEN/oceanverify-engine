"""OVE-13 public replay record (V1.2.5).

A replay record is a public, reviewable summary of one independent replay. It
always starts at review_status=NOT_REVIEWED and never carries an engineering
PASS verdict or private fields. Signature status defaults to NOT_SIGNED and is
kept separate from the replay comparison.
"""
from __future__ import annotations

from typing import Any

from .contract import (
    HEX64,
    RECORD_REQUIRED,
    REPLAY_STATUSES,
    COMPARISON_RESULTS,
    COMPARISON_MODES,
    ReplayContractError,
    find_private_fields,
    validate_replay_package,
    validate_replay_result,
)

RECORD_TYPE = "INDEPENDENT_REPLAY"
RECORD_SCHEMA_VERSION = "1.0"
LIMITATIONS = (
    "Replay match shows the declared public outputs are reproducible in the stated environment; "
    "it does not establish physical validity, structural safety or regulatory compliance.",
    "Review status starts at NOT_REVIEWED; an independent reviewer record is required before any "
    "review conclusion is recorded.",
    "This record carries no engineering PASS verdict and is not an acceptance certificate.",
)


def create_replay_record(package: dict, execution: dict, comparison: dict) -> dict:
    """Build a public replay record from validated package, execution, comparison."""
    validate_replay_package(package)
    validate_replay_result(execution)
    if not isinstance(comparison, dict):
        raise ReplayContractError("comparison must be an object")
    if "outcome" in comparison:
        raise ReplayContractError("comparison must not carry an outcome field")
    mode = comparison.get("mode")
    verdict = comparison.get("comparison")
    if mode not in COMPARISON_MODES:
        raise ReplayContractError("comparison mode is invalid")
    if verdict not in COMPARISON_RESULTS:
        raise ReplayContractError("comparison result is invalid")
    differing = comparison.get("differing_keys", [])
    if not isinstance(differing, list) or any(not isinstance(k, str) for k in differing):
        raise ReplayContractError("differing_keys must be a list of strings")
    fields = comparison.get("fields", [])
    if not isinstance(fields, list) or any(not isinstance(f, str) for f in fields):
        raise ReplayContractError("comparison fields must be a list of strings")
    if execution["replay_status"] == "BLOCKED" and verdict != "NOT_COMPARABLE":
        raise ReplayContractError("a BLOCKED replay cannot claim a comparable result")
    if execution["input_digest"] != package["input_digest"]:
        raise ReplayContractError("execution input_digest does not match package")

    environment = execution.get("environment", {})
    record = {
        "record_type": RECORD_TYPE,
        "schema_version": RECORD_SCHEMA_VERSION,
        "engine_version": package["engine_version"],
        "package_id": package["package_id"],
        "project_id": package["project_id"],
        "source_commit": package["source_commit"],
        "input_digest": package["input_digest"],
        "expected_output_digest": package["expected_output_digest"],
        "replay_status": execution["replay_status"],
        "output_digest": execution["output_digest"],
        "comparison": verdict,
        "comparison_mode": mode,
        "comparison_fields": fields,
        "differing_keys": differing,
        "environment": dict(environment),
        "reason": execution["reason"],
        "verification_scope": "PUBLIC_METHOD_REPLAY",
        "review_status": "NOT_REVIEWED",
        "signature_status": "NOT_SIGNED",
        "limitations": list(LIMITATIONS),
    }
    validate_replay_record(record)
    return record


def validate_replay_record(record: dict) -> None:
    """Validate a public replay record; raise ReplayContractError if invalid."""
    if not isinstance(record, dict):
        raise ReplayContractError("replay record must be an object")
    if find_private_fields(record):
        raise ReplayContractError(
            "replay record contains private fields: "
            + ", ".join(find_private_fields(record)[:5])
        )
    if "outcome" in record:
        raise ReplayContractError("replay record must not carry an engineering outcome field")
    missing = [k for k in RECORD_REQUIRED if k not in record]
    if missing:
        raise ReplayContractError("replay record missing keys: " + ", ".join(missing))
    if record["record_type"] != RECORD_TYPE:
        raise ReplayContractError("record_type must be " + RECORD_TYPE)
    if record["schema_version"] != RECORD_SCHEMA_VERSION:
        raise ReplayContractError("unsupported replay record schema_version")
    if record["review_status"] != "NOT_REVIEWED":
        raise ReplayContractError("a replay record always starts at review_status NOT_REVIEWED")
    if record["signature_status"] != "NOT_SIGNED":
        raise ReplayContractError("replay record signature_status must be NOT_SIGNED")
    if record["replay_status"] not in REPLAY_STATUSES:
        raise ReplayContractError("invalid replay_status")
    if record["comparison"] not in COMPARISON_RESULTS:
        raise ReplayContractError("invalid comparison result")
    if record["comparison_mode"] not in COMPARISON_MODES:
        raise ReplayContractError("invalid comparison_mode")
    if record["replay_status"] == "BLOCKED":
        if record["comparison"] != "NOT_COMPARABLE":
            raise ReplayContractError("BLOCKED replay requires comparison NOT_COMPARABLE")
        if record["output_digest"] != "":
            raise ReplayContractError("BLOCKED replay requires empty output_digest")
    elif not (isinstance(record["output_digest"], str) and HEX64.match(record["output_digest"])):
        raise ReplayContractError("COMPLETED replay requires a 64-hex output_digest")
    for field in ("input_digest", "expected_output_digest"):
        if not isinstance(record[field], str) or not HEX64.match(record[field]):
            raise ReplayContractError(field + " must be a 64-hex digest")
    if not isinstance(record["environment"], dict):
        raise ReplayContractError("environment must be an object")
    if record["verification_scope"] != "PUBLIC_METHOD_REPLAY":
        raise ReplayContractError("verification_scope must be PUBLIC_METHOD_REPLAY")
    limitations = record["limitations"]
    if not isinstance(limitations, list) or not limitations:
        raise ReplayContractError("limitations must be a non-empty list")
    if any(not isinstance(item, str) or not item.strip() for item in limitations):
        raise ReplayContractError("limitations entries must be non-empty strings")
