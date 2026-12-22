"""OVC-11 round 25: a second preservation domain is not a log witness.

Zenodo can hold the anchor bytes under a DOI. Until a record is actually
published, the state is undecided. The package that would be uploaded is
assembled outside the repositories, and the anchor bytes in it are copied byte
for byte.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_zenodo_submission as builder  # noqa: E402
import verify_zenodo_mirror as zenodo  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / zenodo.RECORD_REL


def _record(tmp_path: Path) -> Path:
    data = json.loads(RECORD.read_text(encoding="utf-8"))
    path = tmp_path / "preservation-mirrors.json"
    path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    return path


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_the_second_operator_domain_is_undecided_before_publication():
    status, findings, states = zenodo.check_record(RECORD)
    assert status == "INDETERMINATE"
    assert "ZENODO_RECORD_NOT_PUBLISHED" in findings
    assert states["ZENODO_RECORD_STATUS"] == "INDETERMINATE"
    assert states["PRESERVATION_COMPLETENESS"] == "INDETERMINATE"
    assert states["WITNESS_STATUS"] == "NO_INDEPENDENT_WITNESS_AVAILABLE"


def test_a_published_record_still_needs_an_identifier(tmp_path: Path):
    path = _record(tmp_path)
    data = _read(path)
    data["zenodo_candidate"]["publication_status"] = "PUBLISHED"
    path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    status, findings, states = zenodo.check_record(path)
    assert status == "INDETERMINATE"
    assert "ZENODO_PUBLISHED_WITHOUT_AN_IDENTIFIER" in findings
    assert states["ZENODO_RECORD_STATUS"] == "INDETERMINATE"


def test_a_wrong_expected_anchor_digest_is_a_mismatch(tmp_path: Path):
    path = _record(tmp_path)
    data = _read(path)
    data["zenodo_candidate"]["files"] = [{
        "name": "anchor-bytes.txt", "role": "anchor-bytes", "sha256": "0" * 64}]
    path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    status, findings, states = zenodo.check_record(path)
    assert status == "MISMATCH"
    assert "ZENODO_EXPECTED_ANCHOR_DIGEST_DOES_NOT_MATCH_THE_SUBJECT" in findings


def _zenodo_doi(identifier: str) -> str:
    # A complete DOI is a public identifier. EX-03 lets the gate recognise it
    # by its semantic form, so the prefix is written out without a split or an
    # escaped literal.
    return zenodo.DOI_PREFIX + identifier


def test_a_doi_ending_in_a_version_is_reduced_to_the_record_id():
    candidate = {"record_doi": _zenodo_doi("12345")}
    assert zenodo._record_id(candidate) == "12345"
    candidate = {"record_id": "98765", "record_doi": _zenodo_doi("12345")}
    assert zenodo._record_id(candidate) == "98765"


def test_the_package_copies_the_anchor_bytes_and_checks_out(tmp_path: Path):
    anchor = tmp_path / "anchor.bin"
    anchor.write_bytes(b"first line\r\nsecond line\n")
    bundle = tmp_path / "bundle-source"
    bundle.mkdir()
    (bundle / "checkpoint.txt").write_bytes(b"checkpoint\n")
    out = tmp_path / "submission"

    status, findings = builder.build(anchor, bundle, out)
    assert status == "MATCH" and findings == []
    assert (out / "anchor-bytes.txt").read_bytes() == anchor.read_bytes()
    manifest = _read(out / builder.MANIFEST_NAME)
    names = {item["path"] for item in manifest["files"]}
    assert "anchor-bytes.txt" in names
    assert "README.txt" in names
    assert "bundle/checkpoint.txt" in names
    status, findings = builder.check(out)
    assert status == "MATCH" and findings == []

    (out / "bundle" / "checkpoint.txt").write_bytes(b"a changed checkpoint\n")
    status, findings = builder.check(out)
    assert status == "MISMATCH"
    assert any(item.startswith("ZENODO_FILE_DIGEST_CHANGED") for item in findings)


def test_an_absent_anchor_blocks_the_build(tmp_path: Path):
    status, findings = builder.build(tmp_path / "no-such-anchor",
                                     tmp_path / "no-such-bundle",
                                     tmp_path / "out")
    assert status == "BLOCKED"
    assert any(item.startswith("ZENODO_ANCHOR_ABSENT") for item in findings)
