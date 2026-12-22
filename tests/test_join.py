# -*- coding: utf-8 -*-
"""OVC-12: tests of the join tool.

The tool is the one-command entry of a remote participant, so its own
behaviour has to be checkable in the same way as the entry it leads to. The
tests here cover the two halves that matter: a run that works, and a run
that refuses to work.

The trust runs one way. The release anchor names the digest of the join
manifest and the manifest never names the digest of the anchor. The tests
below check that the tool keeps that direction, that it verifies the anchor
against the transparency log, and that it refuses to go on when a link of
that chain does not hold.

The tests use local files and file URLs. Nothing here reaches the network,
and nothing here depends on a service that a third party would have to trust
in order to check the tool.
"""
import base64
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parent.parent
JOIN_REL = "registry/agent-executions/join.py"
SOURCE_ROOT = BASE.parent / "oceanverify"
REPRODUCE_REL = "verify/reproduce.py"


def _run(manifest: Path, workdir: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(BASE / JOIN_REL), "--manifest", str(manifest),
         "--workdir", str(workdir)],
        capture_output=True, text=True, timeout=600)


def _sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _log_entry(anchor_sha: str, uuid: str, api_shape: bool) -> dict:
    """An entry of the transparency log.

    Two shapes occur. The log service answers with the entry under its own
    identifier, and the copy that is kept in a file of the project has the
    body at the top level. Both have to be read the same way.
    """
    body = json.dumps({"spec": {"data": {"hash": {"value": anchor_sha}}}},
                      sort_keys=True).encode("utf-8")
    encoded = base64.b64encode(body).decode("ascii")
    if api_shape:
        return {uuid: {"body": encoded}}
    return {"body": encoded}


@pytest.fixture()
def workspace(tmp_path):
    """A local publication: an anchor, a log entry, a record, a tool, a guide
    and a manifest that binds them."""
    root = tmp_path / "pub"
    root.mkdir()

    tool = root / "reproduce.py"
    source = BASE / REPRODUCE_REL
    if not source.is_file():
        source = SOURCE_ROOT / REPRODUCE_REL
    shutil.copy2(source, tool)
    guide = root / "REPRODUCE.md"
    guide.write_bytes(b"# guide\n")

    record_path = root / "anchor-publication.json"
    anchor_path = root / "external-anchor.json"
    entry_path = root / "log-entry.json"

    # The manifest is written first. The anchor names its digest, so the
    # manifest cannot name the digest of the anchor.
    manifest = {
        "manifest_schema": "OV-AGENT-JOIN-1",
        "manifest_version": "3.0.0",
        "trust_root": {
            "statement": "The release anchor is the trust root.",
            "release_anchor_publication_record_url": record_path.resolve().as_uri(),
            "transparency_log_base_url": "https://rekor.sigstore.dev",
        },
        "materials": [
            {"role": "reproduction_tool", "url": tool.resolve().as_uri(),
             "sha256": _sha(tool.read_bytes()),
             "size_bytes": tool.stat().st_size},
            {"role": "guide", "url": guide.resolve().as_uri(),
             "sha256": _sha(guide.read_bytes()),
             "size_bytes": guide.stat().st_size},
        ],
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n",
                              encoding="utf-8")
    manifest_sha = _sha(manifest_path.read_bytes())

    anchor = {
        "anchor_schema": "OV-EXTERNAL-ANCHOR-2",
        "publisher": "local test",
        "published_at": "2026-01-01T00:00:00+00:00",
        "join_manifest_sha256": manifest_sha,
    }
    anchor_path.write_bytes(
        json.dumps(anchor, indent=2).encode("utf-8") + b"\n")
    anchor_sha = _sha(anchor_path.read_bytes())

    uuid = "0" * 64
    entry_path.write_text(
        json.dumps(_log_entry(anchor_sha, uuid, api_shape=False),
                   indent=2) + "\n", encoding="utf-8")

    record = {
        "record_schema": "OV-ANCHOR-PUBLICATION-1",
        "record_version": "1.0.0",
        "anchor": {"carrier": {"kind": "local-file",
                               "name": "test",
                               "url": anchor_path.resolve().as_uri()},
                   "sha256": anchor_sha,
                   "size_bytes": anchor_path.stat().st_size},
        "transparency_log": {"name": "test-log",
                             "entry_url": entry_path.resolve().as_uri(),
                             "entry_uuid": uuid},
    }
    record_path.write_text(json.dumps(record, indent=2) + "\n",
                           encoding="utf-8")

    return {"root": root, "manifest": manifest_path, "anchor": anchor_path,
            "record": record_path, "entry": entry_path, "uuid": uuid,
            "manifest_sha256": manifest_sha, "anchor_sha256": anchor_sha}


def test_join_reads_the_manifest_and_reports_the_digest(workspace):
    """The manifest is checked before anything else happens."""
    result = _run(workspace["manifest"], workspace["root"] / "wd")
    assert "MANIFEST_INTEGRITY=MATCH" in result.stdout
    assert "MANIFEST_SHA256=" in result.stdout


def test_join_binds_the_manifest_to_the_release_anchor(workspace):
    """The anchor names the digest of the manifest, and the tool checks it.

    This is the link that makes the manifest an entry point and not a trust
    root. A participant who holds both learns that the manifest is the one
    the release anchored.
    """
    result = _run(workspace["manifest"], workspace["root"] / "wd-bind")
    assert "RELEASE_TRUST_BINDING=MATCH" in result.stdout
    assert "ANCHOR_BINDING=MATCH" in result.stdout


def test_join_reports_a_manifest_that_the_anchor_does_not_bind(workspace):
    """A manifest that was changed after the release is reported, not used
    silently."""
    manifest = json.loads(workspace["manifest"].read_text(encoding="utf-8"))
    manifest["changed_after_the_release"] = True
    changed = workspace["root"] / "manifest-changed.json"
    changed.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    result = _run(changed, workspace["root"] / "wd-changed")
    assert "RELEASE_TRUST_BINDING=MISMATCH" in result.stdout


def test_join_reads_the_log_entry_under_its_own_identifier(workspace):
    """The transparency log answers with the entry under its identifier.

    The entry that the log service returns and the copy that is kept in a
    file of the project have a different shape. The tool has to read both,
    because the shape is a property of the service and not of the content.
    """
    uuid = workspace["uuid"]
    entry = _log_entry(workspace["anchor_sha256"], uuid, api_shape=True)
    workspace["entry"].write_text(json.dumps(entry, indent=2) + "\n",
                                  encoding="utf-8")
    result = _run(workspace["manifest"], workspace["root"] / "wd-log")
    assert "ANCHOR_LOG_BINDING=MATCH" in result.stdout


def test_join_reports_a_log_entry_that_does_not_commit_to_the_anchor(workspace):
    """A log entry about other bytes is a disagreement, not a pass."""
    uuid = workspace["uuid"]
    entry = _log_entry("1" * 64, uuid, api_shape=True)
    workspace["entry"].write_text(json.dumps(entry, indent=2) + "\n",
                                  encoding="utf-8")
    result = _run(workspace["manifest"], workspace["root"] / "wd-log-bad")
    assert "ANCHOR_LOG_BINDING=MISMATCH" in result.stdout


def _carries_a_digest(value) -> bool:
    """True when the value looks like a sha256 digest."""
    if not isinstance(value, str):
        return False
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", value.strip()))


def test_the_manifest_names_no_digest_of_the_anchor(workspace):
    """The binding runs one way only.

    If the manifest named the digest of the anchor, the anchor could not
    name the digest of the manifest without the two digests depending on
    each other. The check is not that the manifest carries no digest at all:
    the publisher key fingerprint and the digest of the release content tree
    are digests and they belong there. The check is that the digest of the
    anchor itself is nowhere in the manifest.
    """
    manifests = [workspace["manifest"]]
    published = BASE / "registry/agent-executions/join-manifest.json"
    if published.is_file():
        manifests.append(published)
    for path in manifests:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        assert "anchor" not in manifest, path.name
        raw = path.read_bytes()
        anchor_sha = _sha((workspace["anchor"].read_bytes()
                           if path == workspace["manifest"] else b""))
        if anchor_sha:
            assert anchor_sha.encode("ascii") not in raw, path.name
        record = BASE / "reports/release/anchor-publication.json"
        if path == published and record.is_file():
            stated = (json.loads(record.read_text(encoding="utf-8"))
                      .get("anchor", {}).get("sha256", ""))
            if stated:
                assert stated.encode("ascii") not in raw, path.name


def test_the_published_manifest_carries_no_anchor_digest():
    """The published manifest must not name the digest of the anchor.

    The published anchor of the release is read from the publication record
    of the project. The manifest is checked against it directly, so the
    circular form cannot be introduced by an edit of one file.
    """
    published = BASE / "registry/agent-executions/join-manifest.json"
    record = BASE / "reports/release/anchor-publication.json"
    if not published.is_file() or not record.is_file():
        pytest.skip("no published anchor in this tree")
    stated = (json.loads(record.read_text(encoding="utf-8"))
              .get("anchor", {}).get("sha256", ""))
    assert stated, "the publication record states no digest of the anchor"
    raw = published.read_bytes()
    assert stated.encode("ascii") not in raw
    manifest = json.loads(raw.decode("utf-8"))
    assert "anchor" not in manifest
    trust = manifest.get("trust_root") or {}
    assert trust.get("release_anchor_publication_record_url")
    # Every digest the manifest states is a digest of something other than
    # the anchor, and the anchor is the only thing that may name the
    # manifest.
    for key, value in trust.items():
        if _carries_a_digest(value):
            assert key != "anchor_sha256", key


def test_join_refuses_an_anchor_that_does_not_match(workspace):
    """The control: bytes that are not the published anchor stop the run.

    The tool must not run the reproduction against bytes that nobody
    published, and it must not report a result about them.
    """
    raw = bytearray(workspace["anchor"].read_bytes())
    raw[0] = raw[0] ^ 0x01
    workspace["anchor"].write_bytes(bytes(raw))
    result = _run(workspace["manifest"], workspace["root"] / "wd-bad")
    assert "ANCHOR_BINDING=MISMATCH" in result.stdout
    assert "REPRODUCTION_RESULT=BLOCKED" in result.stdout
    assert "OBSERVATION_SKELETON=NOT_CREATED" in result.stdout
    assert result.returncode != 0


def test_join_does_not_run_an_unverified_tool(workspace):
    """A material whose digest differs is not executed.

    The reproduction tool is one of the materials, so a copy of it whose
    digest does not match the manifest is never run.
    """
    manifest = json.loads(workspace["manifest"].read_text(encoding="utf-8"))
    for item in manifest["materials"]:
        if item["role"] == "reproduction_tool":
            item["sha256"] = "1" * 64
    bad = workspace["root"] / "manifest-bad-tool.json"
    bad.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    result = _run(bad, workspace["root"] / "wd-bad-tool")
    assert "REPRODUCTION_RESULT=BLOCKED" in result.stdout
    assert "REPRODUCTION_TOOL_DIGEST_MISMATCH" in result.stdout
    assert result.returncode != 0


def test_join_leaves_the_judgements_to_a_reviewer(workspace):
    """The tool reports the four judgements as NOT_JUDGED.

    A program that decided whether an operator was independent could declare
    its own success.
    """
    result = _run(workspace["manifest"], workspace["root"] / "wd-judge")
    assert "INDEPENDENCE_STATUS=NOT_JUDGED" in result.stdout
    assert "ENGINEERING_VALIDITY=NOT_JUDGED" in result.stdout
    assert "EVIDENCE_SUFFICIENCY=NOT_JUDGED" in result.stdout
    assert "ADOPTION_LEVEL=NOT_JUDGED" in result.stdout


def test_join_writes_a_skeleton_that_carries_the_fixed_fields(workspace):
    """The skeleton is a record that a submitter can finish, not a verdict."""
    result = _run(workspace["manifest"], workspace["root"] / "wd-skeleton")
    path = workspace["root"] / "wd-skeleton" / "observation-skeleton.json"
    assert path.is_file(), result.stdout
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["independence_grade"] == "P3"
    assert record["third_party_adoption_claim"] == "NOT_CLAIMED"
    assert record["gate_effect"] == "NONE"
    assert record["engineering_validity"] == "NOT_JUDGED"
    assert record["review_status"] == "NOT_REVIEWED"
    assert record["publisher_trust"] == "NOT_JUDGED"
    # The three identifiers are apart from each other.
    assert set(record["identity"]) >= {"observation_id", "contributor_id",
                                       "execution_id"}
    # The three conditions are apart from each other.
    assert record["environment_independence"]["status"] == "NOT_JUDGED"
    assert record["execution_authenticity"]["status"] == "NOT_JUDGED"
    # The defect link is present, and it is empty rather than missing.
    assert record["previous_defect_reproduction"] == []
    # The control was run and its outcome is recorded.
    assert record["adversarial_checks"]
    assert record["adversarial_checks"][0]["check_id"] == "NEGATIVE-CONTROL-01"


def test_join_refuses_a_manifest_of_another_schema(workspace):
    """A manifest of an unknown format is refused, not guessed at."""
    manifest = json.loads(workspace["manifest"].read_text(encoding="utf-8"))
    manifest["manifest_schema"] = "SOMETHING-ELSE"
    bad = workspace["root"] / "manifest-schema.json"
    bad.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    result = _run(bad, workspace["root"] / "wd-schema")
    assert "MANIFEST_INTEGRITY=BLOCKED" in result.stdout
    assert result.returncode != 0
