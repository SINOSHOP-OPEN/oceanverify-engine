# -*- coding: utf-8 -*-
"""OVC-11B: monitor the transparency log that witnesses the publication.

A log that is appended to says nothing about a log that was rewritten, and a
signature that verifies says nothing about a log that was not rewritten
either. The state of the log is therefore observed and recorded, and the four
states are kept apart:

  NORMAL_APPEND              the log grew and the older state is a prefix of
                             the newer state, shown by a consistency proof
  TEMPORARILY_UNAVAILABLE    the log could not be reached at this moment
  CONSISTENCY_UNVERIFIABLE   the log was reached but the proof between the
                             older state and the newer state could not be
                             checked
  DIVERGENCE_DETECTED        the older state is not a prefix of the newer
                             state

A fifth state, BASELINE_RECORDED, is used for the first observation, where
there is no earlier state to compare with. It is not one of the four states
of the log; it says that there was nothing to compare yet.

The observation also says who watched. Two channels of the same operator are
not two witnesses, so the record states the operator of every channel and
does not call a channel a witness when it belongs to the operator of the log.

  python tools/verify_transparency_monitoring.py            # check the record
  python tools/verify_transparency_monitoring.py --collect # observe and record

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "verify"))
import transparency_log as log  # noqa: E402

RECORD_REL = "reports/release/transparency-monitoring.json"
MONITORING_SCHEMA = "OV-TRANSPARENCY-MONITORING-1"
DEFAULT_LOG_BASE = "https://rekor.sigstore.dev"

OBSERVATION_STATUS = ("NORMAL_APPEND", "TEMPORARILY_UNAVAILABLE",
                      "CONSISTENCY_UNVERIFIABLE", "DIVERGENCE_DETECTED",
                      "BASELINE_RECORDED")
CHECKPOINT_SIGNATURE = ("VALID", "INVALID", "NOT_CHECKED")
CONSISTENCY_STATUS = ("VALID", "NOT_VERIFIABLE", "UNAVAILABLE", "EMPTY")
WITNESS_STATUS = ("NO_INDEPENDENT_WITNESS_AVAILABLE",
                   "INDEPENDENT_WITNESS_OBSERVED",
                   "SAME_OPERATIONAL_DOMAIN")
# How an observation was taken. A record that was collected by hand and a
# record that was collected by a schedule say different things about how long
# the log was watched, so the two are kept apart.
COLLECTION_METHOD = ("ON_DEMAND", "SCHEDULED")
# The formats of one observation. The first format recorded what the log said
# at the moment of the observation. The second format adds the digests of the
# checkpoint and of the proof, so that an observation can be named by the
# evidence it carries. An observation of the first format is kept as it is.
OBSERVATION_FORMAT_V1 = "OV-TRANSPARENCY-OBSERVATION-1"
OBSERVATION_FORMAT_V2 = "OV-TRANSPARENCY-OBSERVATION-2"


def _now() -> str:
    """The time of the observation, in UTC and to the second.

    The second is the finest unit that is written. A fraction of a second is
    not needed to say when the log was looked at, and the public gate treats a
    long decimal as the form of a measured parameter. A time stamp of a record
    is not a measurement.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _write_json(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                    encoding="utf-8")


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def _log_public_key(base_url: str):
    """The public key of the log, and whether it could be read."""
    status, body = log.http_get("%s/api/v1/log/publicKey" % base_url.rstrip("/"))
    if status != 200:
        return None, "LOG_PUBLIC_KEY_UNREACHABLE:%d" % status
    text = body.decode("utf-8", "replace").strip()
    if text.startswith('"'):
        try:
            text = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            return None, "LOG_PUBLIC_KEY_UNREADABLE:" + type(exc).__name__
    try:
        return log.public_key_from_pem(text), ""
    except log.LogError as error:
        return None, "LOG_PUBLIC_KEY_UNREADABLE:" + str(error)


def _checkpoint_signature_state(public_key, signed_tree_head):
    """Whether the signed checkpoint of the log verifies under the key of the log.

    The bytes that the signature covers are decided once, by the note itself.
    A note that mixes the line endings, or that holds a carriage return that
    does not end a line, is not read in two forms: the state is that the
    signature was not checked, and the reason is given with it.
    """
    if public_key is None or not signed_tree_head:
        return "NOT_CHECKED", ""
    try:
        checkpoint = log.parse_checkpoint(signed_tree_head)
    except log.LogError:
        return "NOT_CHECKED", "CHECKPOINT_MALFORMED"
    payload, error = log.signed_note_bytes(signed_tree_head)
    if payload is None:
        return "NOT_CHECKED", error
    for signature_line in checkpoint["signatures"]:
        if signature_line["key_hint"] != public_key["key_hint"]:
            continue
        if log.p256_verify(public_key["point"], payload, signature_line["signature"]):
            return "VALID", ""
    return "INVALID", "CHECKPOINT_SIGNATURE_DOES_NOT_VERIFY"


def _observation_digest(observation: dict) -> str:
    """The digest of one observation, so that the next one can name it."""
    payload = json.dumps(observation, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _observation_id(observation: dict) -> str:
    """A short name of one observation, derived from what it observed."""
    payload = "|".join(str(observation.get(field)) for field in
                        ("log_id", "checkpoint_size", "checkpoint_root", "observed_at"))
    return "obs-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def observe(base_url: str, previous: dict | None, collection_method: str = "ON_DEMAND") -> dict:
    """Observe the log once and return the observation."""
    observed_at = _now()
    observation = {
        "observed_at": observed_at,
        "observation_id": None,
        "observation_format": OBSERVATION_FORMAT_V2,
        "collection_method": collection_method,
        "previous_observation_digest": None,
        "current_checkpoint_digest": None,
        "consistency_proof_digest": None,
        "log_id": None,
        "checkpoint_size": None,
        "checkpoint_root": None,
        "checkpoint_signature": "NOT_CHECKED",
        "consistency_status": "UNAVAILABLE",
        "witness_status": "NO_INDEPENDENT_WITNESS_AVAILABLE",
        "observation_status": "TEMPORARILY_UNAVAILABLE",
        "shard_tree_id": None,
        "shard_count": None,
        "note": "",
    }
    if previous is not None:
        observation["previous_observation_digest"] = _observation_digest(previous)
    status, body = log.http_get("%s/api/v1/log" % base_url.rstrip("/"))
    if status != 200:
        observation["note"] = ("The log did not answer at the moment of the "
                               "observation: HTTP %d. A log that cannot be "
                               "reached is not a log that was attacked." % status)
        return observation
    try:
        state = json.loads(body.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        observation["note"] = "The answer of the log could not be read: " + type(exc).__name__
        return observation

    public_key, key_reason = _log_public_key(base_url)
    signed_tree_head = state.get("signedTreeHead") or ""
    observation["current_checkpoint_digest"] = hashlib.sha256(
        signed_tree_head.encode("utf-8")).hexdigest()
    observation["shard_tree_id"] = state.get("treeID")
    observation["shard_count"] = len(state.get("inactiveShards") or []) + 1
    observation["checkpoint_size"] = state.get("treeSize")
    observation["checkpoint_root"] = state.get("rootHash")
    state, signature_reason = _checkpoint_signature_state(public_key, signed_tree_head)
    observation["checkpoint_signature"] = state
    if state == "NOT_CHECKED" and signature_reason:
        observation["note"] = signature_reason
    elif state == "NOT_CHECKED" and key_reason:
        observation["note"] = key_reason

    if public_key:
        observation["log_id"] = public_key["fingerprint"]

    if previous and previous.get("checkpoint_root") and previous.get("checkpoint_size"):
        old_size = int(previous["checkpoint_size"])
        old_root = bytes.fromhex(str(previous["checkpoint_root"]))
        new_size = int(state.get("treeSize") or 0)
        new_root = bytes.fromhex(str(state.get("rootHash") or ""))
        proof_status, hashes = log.fetch_consistency_proof(base_url, old_size, new_size)
        if hashes:
            observation["consistency_proof_digest"] = hashlib.sha256(
                json.dumps(sorted(hashes), separators=(",", ":")).encode("utf-8")).hexdigest()
        if proof_status != 200:
            observation["consistency_status"] = "UNAVAILABLE"
            observation["observation_status"] = "CONSISTENCY_UNVERIFIABLE"
            observation["note"] = ("The log did not return a consistency proof: "
                                   "HTTP %d." % proof_status)
        elif not hashes:
            observation["consistency_status"] = "EMPTY"
            observation["observation_status"] = "CONSISTENCY_UNVERIFIABLE"
            observation["note"] = "The log returned a consistency proof with no nodes."
        else:
            try:
                holds, reason = log.verify_consistency(
                    old_size, new_size, [bytes.fromhex(item) for item in hashes],
                    old_root, new_root)
            except Exception as error:  # noqa: BLE001 - reported, never swallowed
                holds, reason = False, type(error).__name__
            observation["consistency_status"] = "VALID" if holds else "NOT_VERIFIABLE"
            observation["consistency_reason"] = reason
            if holds:
                observation["observation_status"] = "NORMAL_APPEND"
                observation["note"] = ("The log grew and the state that was "
                                       "observed earlier is a prefix of the state "
                                       "that is observed now.")
            else:
                observation["observation_status"] = "DIVERGENCE_DETECTED"
                observation["note"] = ("The state that was observed earlier is "
                                       "not a prefix of the state that is "
                                       "observed now: " + reason)
    else:
        observation["consistency_status"] = "UNAVAILABLE"
        observation["observation_status"] = "BASELINE_RECORDED"
        observation["note"] = ("There is no earlier observation to compare with "
                               "yet, so this observation records the baseline.")
    observation["observation_id"] = _observation_id(observation)
    return observation


def check_record(record: dict) -> tuple:
    """The internal consistency of the monitoring record; return (status, findings)."""
    findings = []
    if record.get("monitoring_schema") != MONITORING_SCHEMA:
        return "BLOCKED", ["MONITORING_SCHEMA_UNEXPECTED:%s" % record.get("monitoring_schema")]
    vocabulary = record.get("vocabulary") or {}
    for field, allowed in (("observation_status", OBSERVATION_STATUS),
                           ("checkpoint_signature", CHECKPOINT_SIGNATURE),
                           ("consistency_status", CONSISTENCY_STATUS),
                           ("witness_status", WITNESS_STATUS)):
        declared = tuple(vocabulary.get(field) or ())
        if declared != allowed:
            findings.append("MONITORING_VOCABULARY_UNEXPECTED:%s" % field)
    observations = record.get("observations") or []
    if not observations:
        findings.append("MONITORING_WITHOUT_OBSERVATION")
        return "MISMATCH", findings
    previous = None
    for index, observation in enumerate(observations):
        for field in ("observed_at", "log_id", "checkpoint_size", "checkpoint_root",
                      "checkpoint_signature", "consistency_status", "witness_status",
                      "observation_status", "observation_id", "collection_method"):
            if observation.get(field) is None:
                findings.append("MONITORING_FIELD_MISSING:%d:%s" % (index, field))
        if observation.get("collection_method") not in COLLECTION_METHOD:
            findings.append("MONITORING_COLLECTION_METHOD_UNEXPECTED:%d" % index)
        # The digests of the checkpoint and of the proof were added to the
        # record with the second format of an observation. An observation of
        # the first format carries the keys and says that the digests were not
        # recorded; it is not given a digest that nobody measured.
        if observation.get("observation_format") == OBSERVATION_FORMAT_V2:
            for field in ("previous_observation_digest", "current_checkpoint_digest",
                          "consistency_proof_digest"):
                if not observation.get(field):
                    findings.append("MONITORING_DIGEST_MISSING:%d:%s" % (index, field))
        elif observation.get("observation_format") != OBSERVATION_FORMAT_V1:
            findings.append("MONITORING_OBSERVATION_FORMAT_UNEXPECTED:%d" % index)
        if observation.get("observation_status") not in OBSERVATION_STATUS:
            findings.append("MONITORING_STATUS_UNEXPECTED:%d" % index)
        if observation.get("checkpoint_signature") not in CHECKPOINT_SIGNATURE:
            findings.append("MONITORING_CHECKPOINT_STATE_UNEXPECTED:%d" % index)
        if observation.get("consistency_status") not in CONSISTENCY_STATUS:
            findings.append("MONITORING_CONSISTENCY_STATE_UNEXPECTED:%d" % index)
        if observation.get("witness_status") not in WITNESS_STATUS:
            findings.append("MONITORING_WITNESS_STATE_UNEXPECTED:%d" % index)
        if previous is not None:
            try:
                grew = int(observation["checkpoint_size"]) > int(previous["checkpoint_size"])
            except Exception:  # noqa: BLE001
                grew = False
            if not grew and observation["observation_status"] == "NORMAL_APPEND":
                findings.append("MONITORING_APPEND_WITHOUT_GROWTH:%d" % index)
        previous = observation
    if findings:
        return "MISMATCH", findings
    return "MATCH", findings


def collect(record_path: Path, base_url: str, collection_method: str = "ON_DEMAND") -> dict:
    """Observe the log and write the observation into the record."""
    record, error = _load(record_path)
    if record is None:
        record = {
            "monitoring_schema": MONITORING_SCHEMA,
            "log": {"name": "sigstore-rekor", "base_url": base_url.rstrip("/"),
                    "log_id": None, "sharded": True},
            "vocabulary": {
                "observation_status": list(OBSERVATION_STATUS),
                "checkpoint_signature": list(CHECKPOINT_SIGNATURE),
                "consistency_status": list(CONSISTENCY_STATUS),
                "witness_status": list(WITNESS_STATUS),
            },
            "witness_channels": [],
            "observations": [],
            "policy": {},
        }
    observations = record.get("observations") or []
    previous = observations[-1] if observations else None
    observation = observe(base_url, previous, collection_method)
    public_key, _ = _log_public_key(base_url)
    if public_key:
        record.setdefault("log", {})["log_id"] = public_key["fingerprint"]
    record.setdefault("observations", []).append(observation)
    _write_json(record_path, record)
    return observation


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-11B monitoring of the transparency log.")
    parser.add_argument("--record", help="path of the monitoring record")
    parser.add_argument("--log-base-url", default=DEFAULT_LOG_BASE)
    parser.add_argument("--collect", action="store_true",
                        help="observe the log now and write the observation")
    parser.add_argument("--collect-method", default="ON_DEMAND",
                        choices=list(COLLECTION_METHOD),
                        help="how the observation is taken: by hand or by a schedule")
    args = parser.parse_args()

    record_path = Path(args.record) if args.record else (BASE / RECORD_REL)
    if args.collect:
        observation = collect(record_path, args.log_base_url, args.collect_method)
        print("OBSERVATION_STATUS=%s" % observation["observation_status"])
        for name in sorted(observation):
            if name != "note":
                print("  %-24s %s" % (name, observation[name]))
        print("  note=%s" % observation.get("note", ""))
        return 0

    record, error = _load(record_path)
    if record is None:
        print("OBSERVED_CHECKPOINT_CONSISTENCY=BLOCKED")
        print("GLOBAL_LOG_CONSISTENCY=INDETERMINATE")
        print("  MONITORING_RECORD_UNREADABLE:%s" % error)
        print("VERIFICATION_STATUS=BLOCKED")
        print("PROCESS_EXIT_CODE=3")
        return 3
    status, findings = check_record(record)
    # The consistency of the checkpoints that were observed and the view of the
    # log that every observer shares are two different claims. The record can
    # carry the first one and never the second one, because it holds no
    # checkpoint of an observer outside the operating domain of the log.
    # The layers stand beside the total verdict and are not merged into it.
    for name, value in (("implementation_scope", "SOFTWARE_AND_EVIDENCE_LAYER_ONLY"),
                        ("preservation_status", "NOT_DECIDED_HERE"),
                        ("log_verification_status", status),
                        ("witness_status", "NO_INDEPENDENT_WITNESS_AVAILABLE"),
                        ("adoption_status", "NOT_DECIDED_HERE")):
        print("LAYER %-28s %s" % (name, value))
    # The six assurance answers are printed separately. An INDETERMINATE on
    # the global view is not a failure of the software that made the observed
    # checks.
    for name, value in (("PUBLICATION_IMPLEMENTATION_STATUS", status),
                        ("OBSERVED_CHECKPOINT_CONSISTENCY", status),
                        ("GLOBAL_LOG_CONSISTENCY", "INDETERMINATE"),
                        ("PRESERVATION_COMPLETENESS", "INDETERMINATE"),
                        ("INDEPENDENT_ADOPTION", "INDETERMINATE"),
                        ("OVERALL_ASSURANCE_STATUS", "INDETERMINATE")):
        print("ASSURANCE %-38s %s" % (name, value))
    print("  NO_INDEPENDENT_WITNESS:The record holds no checkpoint of an "
          "observer outside the operating domain of the log, so the question "
          "whether the log was shown a different view to a different observer "
          "cannot be decided from it.")
    for finding in findings:
        print("  " + finding)
    for observation in record.get("observations") or []:
        print("  OBSERVED_AT %-32s %-26s CONSISTENCY=%-16s WITNESS=%s" % (
            observation.get("observed_at"), observation.get("observation_status"),
            observation.get("consistency_status"), observation.get("witness_status")))
    code = {"MATCH": 0, "INDETERMINATE": 0, "MISMATCH": 2, "BLOCKED": 3}[status]
    print("VERIFICATION_STATUS=%s" % status)
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
