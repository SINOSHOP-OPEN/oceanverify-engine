"""OVC-11 second round: cross-check the Merkle vectors against a second project.

Two implementations that were written apart from each other can still share a
mistake. This module compares the vectors of this repository with vectors that
were produced by an implementation maintained outside this project, and it
checks that the record of where those vectors came from is complete and is not
presented as an audit.

The comparison runs offline. Nothing is installed, no network is used and no
credential is read or sent.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "verify"))
import generate_rfc6962_reference_vectors as ref  # noqa: E402
import transparency_log as log  # noqa: E402

EXTERNAL_DIR = "verify/external-reference"
PROVENANCE_REL = EXTERNAL_DIR + "/provenance.json"
VECTORS_REL = EXTERNAL_DIR + "/reference-vectors.json"
INTERNAL_REL = "verify/rfc6962-reference-vectors.json"


def _read(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def _external() -> dict:
    return _read(VECTORS_REL)


def _provenance() -> dict:
    return _read(PROVENANCE_REL)


def _holds(first: int, last: int, proof, old_root: bytes, new_root: bytes) -> bool:
    holds, _reason = log.verify_consistency(first, last, proof, old_root, new_root)
    return holds


def _leaves(count: int) -> list:
    return [ref.leaf_hash(ref.leaf_preimage(index)) for index in range(count)]


def test_external_vectors_have_a_complete_provenance():
    """A vector without a record of its source cannot be used as a reference."""
    record = _provenance()
    assert record["external_reference_schema"] == "OV-EXTERNAL-REFERENCE-1"
    implementation = record["implementation"]
    for field in ("project", "repository", "version", "source_commit",
                  "license", "module_archive_url", "module_archive_sha256"):
        assert implementation.get(field), "the provenance is missing %s" % field
    assert implementation["license"] == "Apache-2.0"
    assert len(implementation["source_commit"]) == 40
    assert record["acquisition"]["acquired_at"]
    assert record["verification"]["cases"] == len(_external()["vectors"])


def test_the_vectors_file_is_the_one_the_provenance_names():
    """The digest in the provenance has to be the digest of the frozen file."""
    record = _provenance()
    path = ROOT / record["vectors_file"]
    assert path == (ROOT / VECTORS_REL)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == record["vectors_file_sha256"]


def test_the_external_vectors_are_accepted_by_the_checker():
    """Every external proof has to hold against the checker of this repository."""
    vectors = _external()
    assert vectors["external_vectors_schema"] == "OV-EXTERNAL-REFERENCE-VECTORS-1"
    assert vectors["hash_algorithm"] == "sha256"
    assert len(vectors["vectors"]) == 21
    for vector in vectors["vectors"]:
        proof = [bytes.fromhex(item) for item in vector["proof"]]
        assert _holds(vector["first_size"], vector["last_size"], proof,
                      bytes.fromhex(vector["old_root"]),
                      bytes.fromhex(vector["new_root"])), (
            "the checker refused a proof of the external implementation: %s"
            % vector["name"])


def test_the_two_implementations_compute_the_same_roots_and_proofs():
    """The root hashes and the proofs have to agree field by field.

    This is the check that found the defect in the published vectors of this
    repository: they held the root of double hashed leaves.
    """
    internal = _read(INTERNAL_REL)
    external = _external()
    mine = {item["name"]: item for item in internal["vectors"]}
    theirs = {item["name"]: item for item in external["vectors"]}
    assert sorted(mine) == sorted(theirs)
    for name, item in theirs.items():
        for field in ("first_size", "last_size", "old_root", "new_root", "proof"):
            assert mine[name][field] == item[field], (
                "%s differs from the external implementation in %s" % (name, field))


def test_external_roots_are_the_roots_of_the_named_preimages():
    """The external roots must belong to the tree of the named preimages."""
    external = _external()
    largest = max(external["tree_sizes"])
    leaves = _leaves(largest)
    checked = 0
    for vector in external["vectors"]:
        assert vector["old_root"] == ref.tree_hash(leaves[:vector["first_size"]]).hex()
        assert vector["new_root"] == ref.tree_hash(leaves[:vector["last_size"]]).hex()
        checked += 1
    assert checked == len(external["vectors"])


def test_a_mutated_external_proof_is_refused():
    """An accepted vector is not a blanket acceptance of anything that follows."""
    vector = _external()["vectors"][0]
    proof = [bytes.fromhex(item) for item in vector["proof"]]
    assert len(proof) > 1
    broken = [proof[1], proof[0]] + list(proof[2:])
    assert not _holds(vector["first_size"], vector["last_size"], broken,
                      bytes.fromhex(vector["old_root"]),
                      bytes.fromhex(vector["new_root"]))
    assert not _holds(vector["first_size"], vector["last_size"], proof[:-1],
                      bytes.fromhex(vector["old_root"]),
                      bytes.fromhex(vector["new_root"]))


def test_no_public_document_claims_that_the_vectors_were_audited():
    """Code independence is not an audit and must not be described as one."""
    record = _provenance()
    assert record["independence"]["code_independent"] is True
    assert record["independence"]["maintained_outside_this_project"] is True
    assert record["independence"]["independently_audited"] is False

    forbidden = ("independently audited implementation", "audited by a third party",
                 "third party cryptographic audit", "第三方密码学审计",
                 "已通过第三方审计")
    documents = list((ROOT / "verify").glob("*.md"))
    documents += list((ROOT / "docs").rglob("*.md"))
    documents += [ROOT / "README.md"]
    for path in documents:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8").lower()
        for phrase in forbidden:
            assert phrase.lower() not in text, (
                "%s claims an audit that has not taken place: %s" % (path.name, phrase))
