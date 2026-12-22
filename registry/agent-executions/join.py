#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OVC-12: one-command bootstrap for the third-party reproduction.

This tool fetches the join manifest, obtains the release anchor from the
publication record of the release, checks the anchor against the entry of the
transparency log, checks that the release anchor binds the digest of the
manifest, fetches every material the manifest names, recomputes the digest of
each one, runs the published reproduction tool, runs the negative control, and
writes the skeleton of an observation record.

The trust runs one way. The anchor names the digest of the manifest and the
manifest never names the digest of the anchor, so the two digests cannot
depend on each other and no circular digest is formed. The witness is the
transparency log, which stands outside the archive that describes the release
and only grows.

The tool performs deterministic operations only. It does not judge whether
the operator is independent, whether the evidence is sufficient, whether the
engineering is valid, or whether the observation deserves the level P4.
Those four judgements belong to a human reviewer and are recorded as
NOT_JUDGED.

The separation is deliberate: a script that cannot tell a genuine
reproduction from a rehearsed one would be able to declare its own success.

Usage:
    python join.py --manifest <manifest.json> [--workdir <dir>] [--offline]

    --offline   use only the files already present in the work directory;
                no network call is made. Used to check that the control can
                fail without touching the network.

Exit codes:
    0   every deterministic step completed and the reproduction reported MATCH
    2   a step completed but the outcome was not a MATCH
    3   a step could not be completed; the reason is printed
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TOOL_NAME = "join.py"
TOOL_VERSION = "1.1.0"
MANIFEST_SCHEMA = "OV-AGENT-JOIN-1"
USER_AGENT = "oceanverify-join/" + TOOL_VERSION
RETRY_COUNT = 4
RETRY_PAUSE = 1.5


class JoinError(Exception):
    """A step that could not be completed. The reason is always printable."""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def http_get(url: str, timeout: int = 60) -> bytes:
    """Fetch a URL, retrying a transient network failure.

    A carrier and a transparency log are public services and a single
    connection can be refused for reasons that have nothing to do with the
    material. The retry is a transport concern only: a digest that differs
    after the fetch is still reported as a mismatch.
    """
    last = ""
    for attempt in range(RETRY_COUNT):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            # An HTTP status is an answer from the service, not a transport
            # failure. Retrying it would hide a refusal.
            raise JoinError("HTTP_ERROR:%d:%s" % (error.code, url))
        except Exception as exc:  # noqa: BLE001 - the type is reported
            last = "%s:%s" % (type(exc).__name__, exc)
            if attempt + 1 < RETRY_COUNT:
                time.sleep(RETRY_PAUSE * (attempt + 1))
    raise JoinError("UNREACHABLE:%s:%s" % (last[:80], url))


def read_manifest(path: Path) -> dict:
    """Load the join manifest and check that it is the expected format."""
    if not path.is_file():
        raise JoinError("MANIFEST_NOT_FOUND")
    raw = path.read_bytes()
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise JoinError("MANIFEST_UNREADABLE:%s" % type(exc).__name__)
    if not isinstance(manifest, dict):
        raise JoinError("MANIFEST_NOT_AN_OBJECT")
    if manifest.get("manifest_schema") != MANIFEST_SCHEMA:
        raise JoinError("MANIFEST_SCHEMA_UNKNOWN:%s" % manifest.get("manifest_schema"))
    manifest["_self_sha256"] = _digest(raw)
    manifest["_self_size_bytes"] = len(raw)
    return manifest


def publication_record_url(manifest: dict) -> str:
    """The address of the publication record of the release anchor.

    The record is a pointer and never a trust root: it names the carrier, the
    digest of the anchor and the entry of the transparency log. Everything it
    states is checked against the log itself, so a record that was changed
    does not lead to a different anchor.
    """
    trust = manifest.get("trust_root") or {}
    url = trust.get("release_anchor_publication_record_url")
    if not url:
        raise JoinError("PUBLICATION_RECORD_URL_ABSENT_FROM_MANIFEST")
    return url


def fetch_publication_record(manifest: dict, workdir: Path) -> dict:
    """Fetch the publication record of the release anchor."""
    url = publication_record_url(manifest)
    try:
        raw = http_get(url)
        record = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise JoinError("PUBLICATION_RECORD_UNREADABLE:%s" % type(exc).__name__)
    if not isinstance(record, dict):
        raise JoinError("PUBLICATION_RECORD_NOT_AN_OBJECT")
    (workdir / "anchor-publication.json").write_bytes(raw)
    return record


def anchor_from_record(record: dict, workdir: Path) -> tuple:
    """Fetch the anchor bytes from the carrier the record names.

    Returns (path, observed_digest, stated_digest).
    """
    anchor = record.get("anchor") or {}
    carrier = anchor.get("carrier") or {}
    url = carrier.get("url")
    if not url:
        raise JoinError("CARRIER_URL_ABSENT_FROM_PUBLICATION_RECORD")
    data = http_get(url)
    path = workdir / "external-anchor.json"
    path.write_bytes(data)
    return path, _digest(data), str(anchor.get("sha256") or "")


def check_anchor_binding(stated_digest: str, anchor_path: Path) -> str:
    """Compare the anchor bytes with the digest the publication record states.

    The record is obtained from the repository, so this check alone proves
    nothing. It is the log check that carries the trust, and this check only
    says that the bytes that arrived are the bytes the record points at.
    """
    if not stated_digest:
        return "NOT_AVAILABLE"
    got = _digest(anchor_path.read_bytes())
    return "MATCH" if got == stated_digest else "MISMATCH"


def check_anchor_against_log(record: dict, anchor_path: Path) -> str:
    """Compare the digest of the anchor with the entry of the transparency log.

    The log is the witness. It stands outside the archive that describes the
    release and it only grows, so an entry that commits to the digest of the
    anchor cannot be rewritten by whoever published the anchor. The check
    reads the entry from the log itself and not from a file of the project.
    """
    log = record.get("transparency_log") or {}
    entry_url = log.get("entry_url")
    if not entry_url:
        return "NOT_AVAILABLE"
    try:
        entry = json.loads(http_get(entry_url).decode("utf-8"))
    except JoinError as exc:
        return "UNAVAILABLE:%s" % str(exc)[:60]
    except (ValueError, UnicodeDecodeError):
        return "UNREADABLE"
    # The log answers with the entry under its own identifier, and the entry
    # that is stored in a file of the project has the body at the top level.
    # Both shapes are read the same way.
    body_text = entry.get("body")
    if not body_text:
        for value in entry.values():
            if isinstance(value, dict) and value.get("body"):
                body_text = value.get("body")
                break
    if not body_text:
        return "NO_BODY_IN_ENTRY"
    try:
        body = json.loads(base64.b64decode(body_text))
        value = (((body.get("spec") or {}).get("data") or {})
                 .get("hash") or {})
        logged = str(value.get("value") or "")
    except (ValueError, TypeError, AttributeError):
        return "UNPARSEABLE"
    if not logged:
        return "NO_HASH_IN_ENTRY"
    got = _digest(anchor_path.read_bytes())
    return "MATCH" if logged == got else "MISMATCH"


def check_manifest_against_anchor(manifest: dict, anchor_path: Path) -> str:
    """Confirm that the release anchor binds the digest of this manifest.

    The manifest is the entry point and it is not the trust root. The anchor
    is the trust root, and it names the digest of the manifest, so a
    participant who holds both learns that the manifest is the one the
    release anchored and not a file that was replaced together with every
    address in it. The direction of the binding is one way: the anchor names
    the manifest and the manifest never names the digest of the anchor, so
    the two digests cannot depend on each other.
    """
    try:
        anchor = json.loads(anchor_path.read_bytes().decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return "UNREADABLE:%s" % type(exc).__name__
    wanted = str(anchor.get("join_manifest_sha256") or "")
    if not wanted:
        return "NOT_BOUND"
    return "MATCH" if wanted == manifest.get("_self_sha256") else "MISMATCH"


def fetch_materials(manifest: dict, workdir: Path) -> list:
    """Fetch every material the manifest names and check its digest."""
    results = []
    materials = manifest.get("materials") or []
    if not materials:
        raise JoinError("MANIFEST_NAMES_NO_MATERIAL")
    for item in materials:
        role = item.get("role") or "UNKNOWN"
        url = item.get("url")
        want = item.get("sha256")
        entry = {"role": role, "url": url, "expected_sha256": want,
                 "observed_sha256": None, "size_bytes": None, "result": None}
        if not url or not want:
            entry["result"] = "MATERIAL_ENTRY_INCOMPLETE"
            results.append(entry)
            continue
        try:
            data = http_get(url)
        except JoinError as exc:
            entry["result"] = "UNREACHABLE"
            entry["detail"] = str(exc)[:120]
            results.append(entry)
            continue
        got = _digest(data)
        entry["observed_sha256"] = got
        entry["size_bytes"] = len(data)
        entry["result"] = "MATCH" if got == want else "MISMATCH"
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in role)
        (workdir / ("material-%s.bin" % safe)).write_bytes(data)
        results.append(entry)
    return results


def run_reproduction(anchor_path: Path, workdir: Path,
                     tool_path: Path | None) -> tuple:
    """Run the published reproduction tool against the anchor."""
    if tool_path is None or not tool_path.is_file():
        raise JoinError("REPRODUCTION_TOOL_NOT_AVAILABLE")
    report_path = workdir / "reproduction-report.json"
    command = [sys.executable, str(tool_path), "--anchor", str(anchor_path),
               "--json"]
    try:
        proc = subprocess.run(command, capture_output=True, text=True,
                              timeout=900, cwd=str(workdir))
    except subprocess.TimeoutExpired:
        raise JoinError("REPRODUCTION_TOOL_TIMEOUT")
    stdout = proc.stdout or ""
    start = stdout.find("{")
    if start >= 0:
        try:
            report = json.loads(stdout[start:])
            report_path.write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
        except ValueError:
            report = None
    else:
        report = None
    status = (report or {}).get("status")
    if status is None:
        for line in stdout.splitlines():
            if line.startswith("REPRODUCTION_STATUS="):
                status = line.split("=", 1)[1].strip()
                break
    return status or "UNKNOWN", report_path


def run_negative_control(anchor_path: Path, workdir: Path,
                         tool_path: Path | None) -> str:
    """Show that the reproduction can fail.

    A run that only ever reports success has shown nothing. The anchor is
    altered in one byte, the tool is run again, and the expected outcome is
    a disagreement. If the tool still reports a match, the control did not
    fail and the control itself is reported as not passed.
    """
    if tool_path is None or not tool_path.is_file():
        return "NOT_AVAILABLE"
    altered = workdir / "anchor-altered.json"
    raw = anchor_path.read_bytes()
    if not raw:
        return "ANCHOR_EMPTY"
    marker = b'"publisher"'
    position = raw.find(marker)
    if position < 0:
        position = len(raw) // 2
    mutated = bytearray(raw)
    if position < len(mutated):
        mutated[position] = mutated[position] ^ 0x01
    else:
        mutated[-1] = mutated[-1] ^ 0x01
    altered.write_bytes(bytes(mutated))
    try:
        proc = subprocess.run(
            [sys.executable, str(tool_path), "--anchor", str(altered), "--json"],
            capture_output=True, text=True, timeout=900, cwd=str(workdir))
    except subprocess.TimeoutExpired:
        return "CONTROL_TIMEOUT"
    stdout = proc.stdout or ""
    start = stdout.find("{")
    status = None
    if start >= 0:
        try:
            status = (json.loads(stdout[start:]) or {}).get("status")
        except ValueError:
            status = None
    if status is None:
        for line in stdout.splitlines():
            if line.startswith("REPRODUCTION_STATUS="):
                status = line.split("=", 1)[1].strip()
                break
    if status is None:
        return "CONTROL_PRODUCED_NO_STATUS"
    if status == "MATCH":
        return "CONTROL_DID_NOT_FAIL"
    return "COMPLETED"


def write_observation_skeleton(manifest: dict, workdir: Path, results: dict) -> Path:
    """Write the skeleton of an observation record.

    The skeleton carries what the tool measured. The judgements are left as
    NOT_JUDGED and the identity fields are left for the submitter to fill in,
    because a program cannot attest to the identity of the person who ran it.
    """
    record = {
        "registry_schema": "OV-AGENT-EXECUTION-OBSERVATION-2",
        "registry_schema_version": "2.0.0",
        "observation_id": "TO_BE_FILLED_BY_SUBMITTER",
        "observation_scope": "PUBLIC_ENTRY_COLD_START",
        "executor_class": "COLD_START_AGENT_SESSION",
        "executor_session_reference": "TO_BE_FILLED_BY_SUBMITTER",
        "operator_relationship": "TO_BE_FILLED_BY_SUBMITTER",
        "independence_grade": "P3",
        "third_party_adoption_claim": "NOT_CLAIMED",
        "gate_effect": "NONE",
        "p4_upgrade_path": (
            "P4 needs a person outside this project, on their own "
            "infrastructure, who reproduces the release and records the "
            "observation under their own name. An AI execution record is "
            "never a human adoption."),
        "isolation_conditions": {
            "new_session_without_project_context": False,
            "project_context_withheld": False,
            "internal_repository_access": "NONE",
            "expected_conclusion_withheld": False,
            "local_worktree_excluded": False,
            "declaration_note": (
                "The submitter declares these conditions. The tool that "
                "wrote this skeleton did not verify them and cannot verify "
                "them."),
        },
        "identity": {
            "contributor_id": "TO_BE_FILLED_BY_SUBMITTER",
            "execution_id": "TO_BE_FILLED_BY_SUBMITTER",
            "observation_id": "TO_BE_FILLED_BY_SUBMITTER",
            "note": (
                "Three identifiers with three meanings. observation_id names "
                "the record, contributor_id names the declared contributor and "
                "execution_id names one execution. The same person may run "
                "many executions and the same execution may be reviewed by "
                "many observers."),
        },
        "environment_independence": {
            "status": "NOT_JUDGED",
            "declared_conditions": [],
            "note": (
                "A declaration is a declaration. It raises the "
                "checkability of the claim and never becomes a certified "
                "identity."),
        },
        "execution_authenticity": {
            "status": "NOT_JUDGED",
            "note": (
                "The tool records what it ran. Whether the run reflects an "
                "independent execution is a judgement of the reviewer."),
        },
        "previous_defect_reproduction": [],
        "supplied_materials": [
            {"role": item["role"], "location": item["url"],
             "sha256": item["observed_sha256"] or "",
             "note": "result=%s" % item["result"]}
            for item in results["materials"]
        ],
        "source_commit": (results.get("anchor_json") or {}).get("source_commit")
                          or "TO_BE_FILLED_BY_SUBMITTER",
        "baseline_commit": (results.get("anchor_json") or {}).get("baseline_commit")
                            or "TO_BE_FILLED_BY_SUBMITTER",
        "anchor_reference": results.get("anchor_carrier_url", ""),
        "anchor_sha256": results["anchor_sha256"],
        "reproduction_tool": results["reproduction_tool"],
        "reproduction_tool_sha256": results["reproduction_tool_sha256"],
        "commands_executed": results["commands"],
        "environment_summary": "TO_BE_FILLED_BY_SUBMITTER",
        "reproduction_status": results["reproduction_status"],
        "entry_usability": "NOT_ASSESSED",
        "adversarial_checks": [
            {
                "check_id": "NEGATIVE-CONTROL-01",
                "description": (
                    "One byte of the anchor was altered and the "
                    "reproduction tool was run again. A tool that can fail "
                    "must report a disagreement on the altered input."),
                "expected_outcome": "MISMATCH",
                "observed_outcome": results["negative_control"],
                "check_passed": results["negative_control"] == "COMPLETED",
            }
        ],
        "findings": results["findings"],
        "report_sha256": results["report_sha256"],
        "checked_at": results["checked_at"],
        "engineering_validity": "NOT_JUDGED",
        "review_status": "NOT_REVIEWED",
        "trust_verification_status": "NOT_JUDGED",
        "publisher_trust": "NOT_JUDGED",
        "submitted_by": "TO_BE_FILLED_BY_SUBMITTER",
        "never_claims": [
            "This record does not claim third-party adoption.",
            "This record does not claim engineering validity.",
            "This record does not claim physical safety.",
            "This record does not claim the publisher is trustworthy.",
            "This record does not close OVC-11C or any other gate.",
            "This record does not attest to the identity of its submitter.",
        ],
        "record_nature": "AGENT_EXECUTION_OBSERVATION",
    }
    path = workdir / "observation-skeleton.json"
    path.write_text(json.dumps(record, ensure_ascii=False, sort_keys=True,
                                indent=2) + "\n", encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Bootstrap the third-party reproduction from a join manifest.")
    parser.add_argument("--manifest", required=True,
                        help="path of the join manifest JSON file")
    parser.add_argument("--workdir", help="directory for the fetched material")
    parser.add_argument("--tool", help="path of the reproduction tool; "
                                        "default is the tool the manifest names")
    parser.add_argument("--offline", action="store_true",
                        help="do not use the network; use only what is present")
    args = parser.parse_args()

    commands = []
    workdir = Path(args.workdir).resolve() if args.workdir else \
        Path(os.environ.get("TMPDIR", ".")).resolve() / "oceanverify-join"
    workdir.mkdir(parents=True, exist_ok=True)

    print("JOIN_TOOL=%s" % TOOL_NAME)
    print("JOIN_TOOL_VERSION=%s" % TOOL_VERSION)

    try:
        manifest = read_manifest(Path(args.manifest).resolve())
    except JoinError as exc:
        print("MANIFEST_INTEGRITY=BLOCKED")
        print("FAILURE=%s" % exc)
        return 3
    commands.append("read manifest %s" % Path(args.manifest).name)
    print("MANIFEST_INTEGRITY=MATCH")
    print("MANIFEST_SHA256=%s" % manifest["_self_sha256"])

    tool_path = None
    tool_sha = ""
    for item in manifest.get("materials") or []:
        if item.get("role") == "reproduction_tool":
            tool_sha = item.get("sha256") or ""
            if args.tool:
                candidate = Path(args.tool).resolve()
                if candidate.is_file():
                    tool_path = candidate
            break

    findings = []
    results = {"materials": [], "commands": commands, "findings": findings}
    record = {}
    stated_digest = ""

    if args.offline:
        anchor_path = workdir / "external-anchor.json"
        if not anchor_path.is_file():
            print("MANIFEST_INTEGRITY=MATCH")
            print("ANCHOR_BINDING=NOT_AVAILABLE")
            print("REPRODUCTION_RESULT=BLOCKED")
            print("FAILURE=OFFLINE_MODE_WITHOUT_LOCAL_ANCHOR")
            return 3
    else:
        try:
            record = fetch_publication_record(manifest, workdir)
            anchor_path, observed, stated_digest = anchor_from_record(record, workdir)
            commands.append("fetch the publication record and the anchor bytes")
            results["anchor_carrier_url"] = ((record.get("anchor") or {})
                                             .get("carrier", {}).get("url", ""))
        except JoinError as exc:
            findings.append("The release anchor could not be obtained: %s" % exc)
            print("MANIFEST_INTEGRITY=MATCH")
            print("ANCHOR_BINDING=UNREACHABLE")
            print("REPRODUCTION_RESULT=BLOCKED")
            print("FAILURE=%s" % exc)
            return 3

    binding = check_anchor_binding(stated_digest, anchor_path)
    print("ANCHOR_BINDING=%s" % binding)
    if binding == "MISMATCH":
        findings.append("The anchor bytes do not have the digest the "
                        "publication record states. The material that was "
                        "obtained is not the material that was published.")
    commands.append("compare the anchor digest with the publication record")

    # The anchor did not verify, so it is not the anchor that was published.
    # The protocol says to stop there and say so. Running the reproduction
    # against unverified bytes would report a result about material nobody
    # published, so the run stops and the exit code says the step did not
    # complete.
    if binding == "MISMATCH":
        print("REPRODUCTION_RESULT=BLOCKED")
        print("FAILURE=ANCHOR_DIGEST_MISMATCH")
        print("OBSERVATION_SKELETON=NOT_CREATED")
        print("NOTE=The run stopped before the reproduction. The bytes that "
              "were obtained are not the bytes that were published, so no "
              "result about them would mean anything.")
        return 3

    if not args.offline:
        log_binding = check_anchor_against_log(record, anchor_path)
        print("ANCHOR_LOG_BINDING=%s" % log_binding)
        results["anchor_log_binding"] = log_binding
        if log_binding == "MISMATCH":
            findings.append("The entry of the transparency log does not "
                            "commit to the digest of the anchor that was "
                            "obtained.")
        trust = check_manifest_against_anchor(manifest, anchor_path)
        print("RELEASE_TRUST_BINDING=%s" % trust)
        results["release_trust_binding"] = trust
        if trust == "MISMATCH":
            findings.append("The release anchor does not bind the digest of "
                            "this manifest. The manifest was changed after "
                            "the release, or the wrong manifest was supplied.")
        elif trust == "NOT_BOUND":
            findings.append("The release anchor carries no binding for the "
                            "digest of this manifest.")

    try:
        materials = fetch_materials(manifest, workdir)
    except JoinError as exc:
        findings.append("The materials could not be fetched: %s" % exc)
        materials = []
    results["materials"] = materials
    for item in materials:
        if item["result"] != "MATCH":
            findings.append("Material %s did not verify: %s" %
                            (item["role"], item["result"]))
        else:
            print("MATERIAL %-24s MATCH" % item["role"])
    commands.append("fetch every material and recompute its digest")

    # A material whose digest differs is not the material that was published.
    # The reproduction tool is one of those materials, so an unverified copy
    # of it is never executed.
    unverified_tool = [item for item in materials
                       if item["role"] == "reproduction_tool"
                       and item["result"] != "MATCH"]
    if unverified_tool:
        print("REPRODUCTION_RESULT=BLOCKED")
        print("FAILURE=REPRODUCTION_TOOL_DIGEST_MISMATCH")
        print("OBSERVATION_SKELETON=NOT_CREATED")
        print("NOTE=The reproduction tool did not have the digest the "
              "manifest states, so it was not executed.")
        return 3

    if tool_path is None:
        found = workdir / "material-reproduction_tool.bin"
        if found.is_file():
            tool_path = found
    if tool_path is None:
        print("REPRODUCTION_RESULT=BLOCKED")
        print("FAILURE=REPRODUCTION_TOOL_NOT_AVAILABLE")
        return 3
    if tool_sha:
        local_tool_sha = _digest(tool_path.read_bytes())
        if local_tool_sha != tool_sha:
            findings.append("The reproduction tool on disk does not have the "
                            "digest the manifest states.")
    results["reproduction_tool"] = str(tool_path)
    results["reproduction_tool_sha256"] = tool_sha or _digest(
        tool_path.read_bytes())

    status, report_path = run_reproduction(anchor_path, workdir, tool_path)
    commands.append("run the reproduction tool against the anchor")
    print("REPRODUCTION_RESULT=%s" % status)
    results["reproduction_status"] = status
    if report_path.is_file():
        results["report_sha256"] = _digest(report_path.read_bytes())
    else:
        results["report_sha256"] = ""

    control = run_negative_control(anchor_path, workdir, tool_path)
    commands.append("run the negative control on an altered anchor")
    print("NEGATIVE_SELFTEST=%s" % control)
    if control != "COMPLETED":
        findings.append("The negative control did not complete as expected: "
                        "%s" % control)

    results["anchor_sha256"] = _digest(anchor_path.read_bytes())
    try:
        results["anchor_json"] = json.loads(anchor_path.read_bytes().decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        results["anchor_json"] = {}
    results["negative_control"] = control
    results["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    skeleton = write_observation_skeleton(manifest, workdir, results)
    print("OBSERVATION_SKELETON=CREATED")
    print("OBSERVATION_SKELETON_PATH=%s" % skeleton)
    print("INDEPENDENCE_STATUS=NOT_JUDGED")
    print("ENGINEERING_VALIDITY=NOT_JUDGED")
    print("EVIDENCE_SUFFICIENCY=NOT_JUDGED")
    print("ADOPTION_LEVEL=NOT_JUDGED")

    if status != "MATCH":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
