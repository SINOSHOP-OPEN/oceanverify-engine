# -*- coding: utf-8 -*-
"""Reference vectors of RFC 6962, produced by an independent implementation.

The consistency proof of a transparency log is only worth something if the
checker of the proof agrees with the standard and not only with itself. This
tool writes the reference vectors of RFC 6962 section 2.1 and section 2.1.2.

The implementation in this file is written from the text of the RFC. It does
not import the module of the repository that checks the proofs and it does not
share a line of Merkle code with it. A vector is therefore a statement about
the standard and not a statement about this repository: if the checker and
this file disagree, one of the two is wrong, and the file is the one that was
written without looking at the checker.

Two implementations that were written apart can still be wrong in the same
way, so the vectors of this file are compared with the vectors of an
implementation that is maintained outside this project. The file of those
vectors, and the record of where they come from, are published beside this
one. The comparison is what caught the defect that the correction in the file
of the vectors records.

Only the standard library is used. Nothing is installed, no credential is
read and no credential is sent.

  python tools/generate_rfc6962_reference_vectors.py            # write the file
  python tools/generate_rfc6962_reference_vectors.py --check    # compare with it

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
VECTORS_REL = "verify/rfc6962-reference-vectors.json"

VECTORS_SCHEMA = "OV-RFC6962-REFERENCE-VECTORS-1"

# The tree sizes the vectors are made of. Every pair below is a case in which
# the old tree is a prefix of the new tree, which is the situation the
# consistency proof of RFC 6962 describes.
TREE_PAIRS = (
    (8, 1), (8, 4), (8, 7),
    (16, 1), (16, 2), (16, 3), (16, 4), (16, 5), (16, 7),
    (16, 8), (16, 9), (16, 12), (16, 15),
    (32, 1), (32, 16), (32, 17), (32, 31),
    (64, 1), (64, 33), (64, 63),
)


def leaf_preimage(index: int) -> bytes:
    """The bytes of one leaf of the vector tree."""
    return b"oceanverify-rfc6962-vector/leaf/%d" % index


def leaf_hash(data: bytes) -> bytes:
    """The leaf hash of RFC 6962 section 2.1."""
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """The node hash of RFC 6962 section 2.1."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def tree_hash(leaf_hashes) -> bytes:
    """The Merkle tree hash of RFC 6962 section 2.1.

    The argument is the list of the leaf hashes of the tree, not the list of
    the data of the leaves: the leaf hash of RFC 6962 section 2.1 is applied
    once, to the data of the leaf, and not again here.

    The hash of the empty tree is the hash of the empty string, the hash of a
    tree of one leaf is the hash of that leaf, and the hash of a larger tree is
    the node hash of the two halves, the left half holding the largest power of
    two that is smaller than the number of leaves.
    """
    if not leaf_hashes:
        return hashlib.sha256(b"").digest()
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    split = 1
    while split * 2 < len(leaf_hashes):
        split *= 2
    return node_hash(tree_hash(leaf_hashes[:split]), tree_hash(leaf_hashes[split:]))


def sub_proof(first: int, leaf_hashes, boundary: bool) -> list:
    """The SUBPROOF function of RFC 6962 section 2.1.2.

    The proof of the consistency of two tree sizes is built from the proof of
    the left half of the new tree and the hash of the right half, or from the
    proof of the right half and the hash of the left half, depending on where
    the boundary between the two tree sizes falls.
    """
    size = len(leaf_hashes)
    if first == size:
        return [] if boundary else [tree_hash(leaf_hashes)]
    split = 1
    while split * 2 < size:
        split *= 2
    if first <= split:
        return (sub_proof(first, leaf_hashes[:split], boundary)
                + [tree_hash(leaf_hashes[split:])])
    return (sub_proof(first - split, leaf_hashes[split:], False)
            + [tree_hash(leaf_hashes[:split])])


def consistency_proof(first: int, leaf_hashes) -> list:
    """The consistency proof of RFC 6962 section 2.1.2."""
    return sub_proof(first, leaf_hashes, True)


def build() -> dict:
    """Build the reference vectors."""
    largest = max(size for size, _ in TREE_PAIRS)
    leaves = [leaf_hash(leaf_preimage(index)) for index in range(largest)]

    vectors = []
    for size, first in TREE_PAIRS:
        proof = consistency_proof(first, leaves[:size])
        vectors.append({
            "name": "tree-%d-proof-from-%d" % (size, first),
            "first_size": first,
            "last_size": size,
            "old_root": tree_hash(leaves[:first]).hex(),
            "new_root": tree_hash(leaves[:size]).hex(),
            "proof": [item.hex() for item in proof],
            "expected_verdict": "MATCH",
            "note": "The old tree of %d leaves is a prefix of the new tree of %d "
                    "leaves. The proof is the one that RFC 6962 section 2.1.2 "
                    "defines for this pair of sizes." % (first, size),
        })

    equal_size = 16
    equal_root = tree_hash(leaves[:equal_size]).hex()
    vectors.append({
        "name": "tree-%d-proof-from-%d" % (equal_size, equal_size),
        "first_size": equal_size,
        "last_size": equal_size,
        "old_root": equal_root,
        "new_root": equal_root,
        "proof": [],
        "expected_verdict": "MATCH",
        "note": "Two trees of the same size need no proof at all: the empty "
                "proof is the proof of their consistency.",
    })

    return {
        "vectors_schema": VECTORS_SCHEMA,
        "hash_algorithm": "sha256",
        "leaf_domain_separator": "0x00",
        "node_domain_separator": "0x01",
        "leaf_preimage_template": "oceanverify-rfc6962-vector/leaf/<index>",
        "description": "Reference vectors of the Merkle tree hash and of the "
                       "consistency proof of RFC 6962. A checker of the proofs "
                       "of a transparency log can be compared with them "
                       "without a network and without a log.",
        "source": "An implementation written from the text of RFC 6962 "
                  "sections 2.1 and 2.1.2, which does not import the module of "
                  "this repository that checks the proofs and shares no Merkle "
                  "code with it. It is an independent implementation, not an "
                  "audited one: no third party has reviewed it, and the "
                  "repository does not claim that one has.",
        "corrections": [
            {
                "corrected_at": "2026-12-21T22:27:55+00:00",
                "previous_claim": "The published vectors held the tree hashes "
                                  "of trees whose leaves were the leaf hashes "
                                  "of the preimages, so the leaf hash of RFC "
                                  "6962 section 2.1 was applied twice.",
                "subject": "the tree hash of the reference vectors",
                "true_cause": "The tree hash of the reference implementation "
                              "took the data of the leaves and applied the leaf "
                              "hash to it, and the file of the vectors gave it "
                              "the leaf hashes instead of the data. Every root "
                              "of the published vectors was therefore the root "
                              "of a tree of leaves that are the leaf hashes of "
                              "the preimages, and not the root of the tree of "
                              "the preimages themselves.",
                "evidence": "The vectors that an implementation maintained "
                            "outside this project produces for the same "
                            "preimages give the root of the tree of eight "
                            "leaves as ab195b459e31864cf590650aa3f6198b69127cff35223c3f6969d2596a48d89d. "
                            "The published file gave c4b9f7787f572a73e33e85384790d38fe08670c63e4ab07c81da3e43a5eda748, "
                            "which is the root of the tree of the double hashed "
                            "leaves.",
                "rule_now": "The leaf hash of RFC 6962 section 2.1 is applied "
                            "once, to the data of the leaf. The vectors of this "
                            "repository are compared with the vectors of an "
                            "implementation that is maintained elsewhere, so "
                            "that a file that no longer describes the standard "
                            "is caught from the outside.",
            }
        ],
        "boundary": "Software and evidence layer only. These vectors say what "
                    "the standard requires of a consistency proof. They say "
                    "nothing about any log, any publisher and any entry.",
        "vectors": vectors,
        "boundary_expectations": [
            {"name": "equal_tree_size", "expected_verdict": "MATCH",
             "note": "Two trees of the same size are consistent when the roots "
                     "are equal and the proof is empty."},
            {"name": "equal_tree_size_with_a_proof", "expected_verdict": "MISMATCH",
             "note": "A proof for two trees of the same size has to be empty."},
            {"name": "equal_tree_size_with_other_roots", "expected_verdict": "MISMATCH",
             "note": "Two trees of the same size with different roots are not "
                     "consistent."},
            {"name": "old_tree_is_prefix", "expected_verdict": "MATCH",
             "note": "The old tree is a prefix of the new tree, so a proof "
                     "exists and holds."},
            {"name": "wrong_old_root", "expected_verdict": "MISMATCH",
             "note": "A proof of the old tree against another old root does "
                     "not hold."},
            {"name": "wrong_new_root", "expected_verdict": "MISMATCH",
             "note": "A proof of the new tree against another new root does "
                     "not hold."},
            {"name": "reordered_nodes", "expected_verdict": "MISMATCH",
             "note": "A proof whose nodes are in another order does not hold."},
            {"name": "truncated_proof", "expected_verdict": "MISMATCH",
             "note": "A proof that misses a node does not hold."},
            {"name": "extra_nodes", "expected_verdict": "MISMATCH",
             "note": "A proof that carries a node too many does not hold."},
            {"name": "invalid_tree_sizes", "expected_verdict": "MISMATCH",
             "note": "A proof for a tree size of zero, or for a new tree that "
                     "is smaller than the old tree, does not hold."},
            {"name": "empty_or_malformed_proof", "expected_verdict": "MISMATCH",
             "note": "An empty proof for two trees of different sizes, and a "
                     "proof whose nodes are not hashes, do not hold."},
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Write the reference vectors of RFC 6962, or compare them.")
    parser.add_argument("--check", action="store_true",
                        help="compare the file with the vectors and do not write")
    args = parser.parse_args()

    vectors = build()
    rendered = json.dumps(vectors, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    path = BASE / VECTORS_REL

    if args.check:
        if not path.is_file():
            print("RFC6962_REFERENCE_VECTORS=MISSING")
            print("  FILE_ABSENT:%s" % VECTORS_REL)
            return 2
        if path.read_bytes().decode("utf-8") != rendered:
            print("RFC6962_REFERENCE_VECTORS=STALE")
            print("  FILE_DIFFERS_FROM_THE_REFERENCE_IMPLEMENTATION:%s" % VECTORS_REL)
            return 2
        print("RFC6962_REFERENCE_VECTORS=MATCH")
        print("  VECTORS=%d" % len(vectors["vectors"]))
        print("  BOUNDARY_CASES=%d" % len(vectors["boundary_expectations"]))
        return 0

    # The bytes are written as they are, so that the published file is the
    # same file on every platform. A text mode write would give the file the
    # line endings of the machine that wrote it, and the digest of a public
    # artifact would then depend on where it was built.
    path.write_bytes(rendered.encode("utf-8"))
    print("RFC6962_REFERENCE_VECTORS_WRITTEN=" + VECTORS_REL)
    print("  VECTORS=%d" % len(vectors["vectors"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
