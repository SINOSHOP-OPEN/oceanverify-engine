"""OVC-11B consistency proof of RFC 6962: reference vectors and boundaries.

A consistency proof is the one part of the evidence of a publication that is
about the log itself rather than about one entry: it says that the tree the
publication saw and the tree the checkpoint names are the same tree. A checker
of that proof can be wrong in two ways at once, by accepting a proof that does
not hold and by refusing a proof that holds. Both are invisible as long as
the checker is compared with itself.

The vectors of RFC 6962 section 2.1 and section 2.1.2 are therefore produced
by an implementation that was written from the text of the RFC and that shares
no Merkle code with the checker of this repository. The checker is asked to
accept the vectors, and the boundary cases are asked one by one whether the
checker refuses them.

The vectors that the repository publishes are compared with the ones that the
reference implementation produces, so that a file that no longer describes
the standard is caught.

No private content. No network. No credential is read or sent.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "verify"))
import generate_rfc6962_reference_vectors as ref  # noqa: E402
import transparency_log as log  # noqa: E402

VECTORS_REL = "verify/rfc6962-reference-vectors.json"


def _vectors() -> dict:
    return json.loads((ROOT / VECTORS_REL).read_text(encoding="utf-8"))


def _leaves(count: int) -> list:
    return [ref.leaf_hash(ref.leaf_preimage(index)) for index in range(count)]


def _holds(first: int, last: int, proof, old_root: bytes, new_root: bytes) -> bool:
    holds, _reason = log.verify_consistency(first, last, proof, old_root, new_root)
    return holds


def _reference_vector(first: int, last: int):
    """One consistency proof made by the reference implementation."""
    leaves = _leaves(max(first, last))
    proof = ref.consistency_proof(first, leaves[:last])
    old_root = ref.tree_hash(leaves[:first])
    new_root = ref.tree_hash(leaves[:last])
    return proof, old_root, new_root


def test_consistency_rfc6962_reference_vectors():
    """Every published vector of the RFC has to be accepted, and has to be
    the vector the reference implementation produces."""
    published = _vectors()
    assert published["vectors_schema"] == ref.VECTORS_SCHEMA
    assert published["hash_algorithm"] == "sha256"

    assert published == ref.build(), (
        "the published reference vectors differ from the ones the reference "
        "implementation produces; the file no longer describes the standard")

    for vector in published["vectors"]:
        first = vector["first_size"]
        last = vector["last_size"]
        proof = [bytes.fromhex(item) for item in vector["proof"]]
        old_root = bytes.fromhex(vector["old_root"])
        new_root = bytes.fromhex(vector["new_root"])
        assert _holds(first, last, proof, old_root, new_root), (
            "the checker refused a vector of RFC 6962: %s" % vector["name"])
        assert vector["expected_verdict"] == "MATCH"


def test_consistency_equal_tree_size():
    """Two trees of the same size need no proof, and their roots have to be
    the same."""
    leaves = _leaves(16)
    root = ref.tree_hash(leaves[:16])

    assert _holds(16, 16, [], root, root)

    holds, reason = log.verify_consistency(16, 16, [], root, root)
    assert holds and reason == "CONSISTENCY_PROOF_VALID"

    # A proof that is not empty does not belong to two trees of the same size.
    assert not _holds(16, 16, [root], root, root)

    # Two trees of the same size with different roots are not consistent.
    other = ref.tree_hash(leaves[:15])
    assert not _holds(16, 16, [], root, other)
    assert not _holds(16, 16, [], other, root)


def test_consistency_old_tree_is_prefix():
    """The old tree has to be a prefix of the new tree, and then the proof
    holds."""
    leaves = _leaves(32)
    for first, last in ((1, 32), (8, 32), (16, 32), (17, 32), (31, 32)):
        proof, old_root, new_root = _reference_vector(first, last)
        assert _holds(first, last, proof, old_root, new_root), (
            "the proof of the prefix %d of %d does not hold" % (first, last))

    # A new tree that is smaller than the old tree has no such proof.
    proof, old_root, new_root = _reference_vector(16, 32)
    assert not _holds(32, 16, proof, old_root, new_root)


def test_consistency_wrong_old_root():
    """A proof that does not belong to the old root is refused."""
    proof, old_root, new_root = _reference_vector(8, 16)
    wrong_old = ref.tree_hash(_leaves(8)[:7])
    assert wrong_old != old_root
    assert not _holds(8, 16, proof, wrong_old, new_root)


def test_consistency_wrong_new_root():
    """A proof that does not belong to the new root is refused."""
    proof, old_root, new_root = _reference_vector(8, 16)
    wrong_new = ref.tree_hash(_leaves(17)[:17])
    assert wrong_new != new_root
    assert not _holds(8, 16, proof, old_root, wrong_new)


def test_consistency_reordered_nodes():
    """A proof whose nodes stand in another order is refused."""
    proof, old_root, new_root = _reference_vector(3, 16)
    assert len(proof) >= 2
    reordered = [proof[1], proof[0]] + list(proof[2:])
    assert not _holds(3, 16, reordered, old_root, new_root)

    reversed_proof = list(reversed(proof))
    assert not _holds(3, 16, reversed_proof, old_root, new_root)


def test_consistency_truncated_proof():
    """A proof that misses a node is refused."""
    proof, old_root, new_root = _reference_vector(5, 16)
    assert len(proof) >= 2
    assert not _holds(5, 16, proof[:-1], old_root, new_root)
    assert not _holds(5, 16, [], old_root, new_root)


def test_consistency_extra_nodes():
    """A proof that carries a node too many is refused."""
    proof, old_root, new_root = _reference_vector(5, 16)
    extra = list(proof) + [bytes(32)]
    assert not _holds(5, 16, extra, old_root, new_root)


def test_consistency_invalid_tree_sizes():
    """A tree size of zero, and a new tree that is smaller than the old one,
    have no consistency proof."""
    proof, old_root, new_root = _reference_vector(8, 16)
    assert not _holds(0, 16, proof, old_root, new_root)
    assert not _holds(16, 8, proof, old_root, new_root)
    assert not _holds(-1, 16, proof, old_root, new_root)

    holds, reason = log.verify_consistency(0, 16, proof, old_root, new_root)
    assert not holds
    assert reason in ("CONSISTENCY_PROOF_FROM_EMPTY_TREE", "CONSISTENCY_SIZES_INVERTED")


def test_consistency_empty_or_malformed_proof():
    """A proof that is empty for two different sizes, and a proof whose nodes
    are not hashes, are refused."""
    proof, old_root, new_root = _reference_vector(8, 16)
    assert not _holds(8, 16, [], old_root, new_root)
    assert not _holds(8, 16, [b"", b""], old_root, new_root)
    assert not _holds(8, 16, [bytes(31)], old_root, new_root)

    holds, reason = log.verify_consistency(8, 16, [], old_root, new_root)
    assert not holds
    assert reason in ("CONSISTENCY_PROOF_EMPTY", "CONSISTENCY_PROOF_LENGTH")


@pytest.mark.parametrize("case", _vectors()["boundary_expectations"])
def test_consistency_boundary_expectations_are_published(case):
    """Every boundary case that the tests above exercise has to be named in
    the published vectors, so that a reader sees which behaviour is promised
    and not only which behaviour is implemented."""
    assert case["name"]
    assert case["expected_verdict"] in ("MATCH", "MISMATCH")
    assert case["note"]


def test_consistency_boundary_expectations_and_tests_agree():
    """The boundary cases that are promised and the boundary cases that are
    tested have to be the same ones, one for one."""
    promised = [case["name"] for case in _vectors()["boundary_expectations"]]
    covered = {
        "equal_tree_size": "test_consistency_equal_tree_size",
        "equal_tree_size_with_a_proof": "test_consistency_equal_tree_size",
        "equal_tree_size_with_other_roots": "test_consistency_equal_tree_size",
        "old_tree_is_prefix": "test_consistency_old_tree_is_prefix",
        "wrong_old_root": "test_consistency_wrong_old_root",
        "wrong_new_root": "test_consistency_wrong_new_root",
        "reordered_nodes": "test_consistency_reordered_nodes",
        "truncated_proof": "test_consistency_truncated_proof",
        "extra_nodes": "test_consistency_extra_nodes",
        "invalid_tree_sizes": "test_consistency_invalid_tree_sizes",
        "empty_or_malformed_proof": "test_consistency_empty_or_malformed_proof",
    }
    assert sorted(promised) == sorted(covered)
    for name in sorted(set(covered.values())):
        assert hasattr(sys.modules[__name__], name), (
            "a promised boundary case names a test that does not exist: %s" % name)
