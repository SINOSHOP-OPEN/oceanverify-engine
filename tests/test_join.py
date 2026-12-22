# -*- coding: utf-8 -*-
"""OVC-12: tests of the join tool.

The tool is the one-command entry of a remote participant, so its own
behaviour has to be checkable in the same way as the entry it leads to. The
tests here cover the two halves that matter: a run that works, and a run
that refuses to work.

The tests use local files and file URLs. Nothing here reaches the network,
and nothing here depends on a service that a third party would have to trust
in order to check the tool.
"""
import json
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


@pytest.fixture()
def workspace(tmp_path):
    """A local publication: an anchor, a tool, a guide and a manifest."""
    root = tmp_path / "pub"
    root.mkdir()
    anchor = root / "external-anchor.json"
    anchor.write_bytes(b'{"anchor_schema":"OV-EXTERNAL-ANCHOR-2",'
                       b'"publisher":"local test","published_at":'
                       b'"2026-01-01T00:00:00+00:00"}\n')
    tool = root / "reproduce.py"
    source = BASE / REPRODUCE_REL
    if not source.is_file():
        source = SOURCE_ROOT / REPRODUCE_REL
    shutil.copy2(source, tool)
    guide = root / "REPRODUCE.md"
    guide.write_bytes(b"# guide\n")
    manifest = {
        "manifest_schema": "OV-AGENT-JOIN-1",
        "manifest_version": "2.0.0",
        "anchor": {"carrier_url": anchor.resolve().as_uri(),
                   "sha256": _sha(anchor.read_bytes()),
                   "size_bytes": anchor.stat().st_size},
        "materials": [
            {"role": "reproduction_tool", "url": tool.resolve().as_uri(),
             "sha256": _sha(tool.read_bytes()),
             "size_bytes": tool.stat().st_size},
            {"role": "guide", "url": guide.resolve().as_uri(),
             "sha256": _sha(guide.read_bytes()),
             "size_bytes": guide.stat().st_size},
        ],
    }
    path = root / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {"root": root, "manifest": path, "anchor": anchor}


def test_join_reads_the_manifest_and_reports_the_digest(workspace):
    """The manifest is checked before anything else happens."""
    result = _run(workspace["manifest"], workspace["root"] / "wd")
    assert "MANIFEST_INTEGRITY=MATCH" in result.stdout
    assert "MANIFEST_SHA256=" in result.stdout


def test_join_refuses_an_anchor_that_does_not_match(workspace):
    """The control: a manifest that names the wrong digest stops the run.

    The tool must not run the reproduction against bytes that nobody
    published, and it must not report a result about them.
    """
    manifest = json.loads(workspace["manifest"].read_text(encoding="utf-8"))
    manifest["anchor"]["sha256"] = "0" * 64
    bad = workspace["root"] / "manifest-bad.json"
    bad.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    result = _run(bad, workspace["root"] / "wd-bad")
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
