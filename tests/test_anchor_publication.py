"""OVC-10 external anchor publication tests (synthetic, offline).

A third party checks the publication of an external anchor without holding any
internal credential. These tests exercise that path without a network: a
synthetic transparency log, a synthetic publisher key and a synthetic log
entry are built here, and the verifier is asked to confirm them. Every
negative case changes exactly one element, so a check that stops working is
visible rather than silent.

The published record of this repository is checked as well, offline: the
publisher signature has to verify against the published public key, and the
carrier has to be independent of the repositories that hold the archive.

No private content. No network. No credential is read or sent.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "verify"))
import transparency_log as log  # noqa: E402
import anchor_publication as ap  # noqa: E402
import publish_anchor as pub  # noqa: E402
import verify_anchor_publication as vap  # noqa: E402

RECORD_REL = "reports/release/anchor-publication.json"
PUBLIC_KEY_REL = "reports/release/anchor-publisher-public.pem"
BUNDLE_MANIFEST_REL = "verify/anchor-publication-manifest.json"
SCHEMA_REL = "verify/anchor-publication.schema.json"

OID_EC_PUBLIC_KEY = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
OID_PRIME256V1 = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])

ANCHOR_TEXT = b'{"anchor_schema":"OV-EXTERNAL-ANCHOR-2","publisher":"synthetic"}'


# --- synthetic key material -------------------------------------------------

def _scalar(seed_text: str) -> int:
    seed = hashlib.sha256(seed_text.encode("utf-8")).digest()
    return int.from_bytes(seed, "big") % (log.ORDER - 1) + 1


def _spki_der(point) -> bytes:
    algorithm = log.der_element(0x30, OID_EC_PUBLIC_KEY + OID_PRIME256V1)
    body = b"\x00\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
    return log.der_element(0x30, algorithm + log.der_element(0x03, body))


def _pem(kind: str, der: bytes) -> str:
    encoded = base64.b64encode(der).decode("ascii")
    lines = [encoded[index:index + 64] for index in range(0, len(encoded), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (kind, "\n".join(lines), kind)


def _public_pem(scalar: int) -> str:
    return _pem("PUBLIC KEY", _spki_der(log.public_point_from_scalar(scalar)))


def _private_pem(scalar: int) -> str:
    body = (log.der_element(0x02, b"\x01")
            + log.der_element(0x04, scalar.to_bytes(32, "big")))
    return _pem("EC PRIVATE KEY", log.der_element(0x30, body))


# --- an independent Merkle tree ---------------------------------------------

def _tree_root(leaves) -> bytes:
    """The root of a tree built level by level, as RFC 6962 describes it."""
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return log.hash_children(_tree_root(leaves[:split]), _tree_root(leaves[split:]))


def _audit_path(leaves, index: int):
    """The sibling hashes on the path from a leaf to the root.

    The order is the one RFC 6962 uses: the sibling of the leaf comes
    first, the sibling of the root comes last.
    """
    path = []
    nodes = list(leaves)
    position = index
    while len(nodes) > 1:
        split = 1
        while split * 2 < len(nodes):
            split *= 2
        if position < split:
            path.append(_tree_root(nodes[split:]))
            nodes = nodes[:split]
        else:
            path.append(_tree_root(nodes[:split]))
            nodes = nodes[split:]
            position -= split
    path.reverse()
    return path


# --- a synthetic publication ------------------------------------------------

class Synthetic:
    """A synthetic anchor publication: a log, a publisher and an entry."""

    def __init__(self, anchor_bytes: bytes = ANCHOR_TEXT):
        self.anchor_bytes = anchor_bytes
        self.log_scalar = _scalar("ovc10-synthetic-log")
        self.publisher_scalar = _scalar("ovc10-synthetic-publisher")
        self.log_pem = _public_pem(self.log_scalar)
        self.publisher_pem = _public_pem(self.publisher_scalar)
        self.log_key = log.public_key_from_pem(self.log_pem)

        digest = hashlib.sha256(anchor_bytes).hexdigest()
        signature = log.p256_sign(self.publisher_scalar, anchor_bytes)
        body = {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": digest}},
                "signature": {
                    "content": base64.b64encode(signature).decode("ascii"),
                    "publicKey": {"content": base64.b64encode(
                        self.publisher_pem.encode("utf-8")).decode("ascii")},
                },
            },
        }
        body_bytes = log.jcs_canonicalize(body)
        self.body_b64 = base64.b64encode(body_bytes).decode("ascii")

        leaves = []
        for filler in range(7):
            leaves.append(log.hash_leaf(("filler " + str(filler)).encode("utf-8")))
        # The body of the entry sits in the middle of the tree, so the audit
        # path has a sibling on the left and a sibling on the right.
        self.index = 3
        leaves.insert(self.index, log.hash_leaf(body_bytes))
        self.size = len(leaves)
        self.root = _tree_root(leaves)
        self.path = _audit_path(leaves, self.index)

        note = ("%s\n%d\n%s\n" % ("synthetic-log", self.size,
                                  base64.b64encode(self.root).decode("ascii")))
        signed = log.p256_sign(self.log_scalar, note.encode("utf-8"))
        raw = self.log_key["key_hint"].to_bytes(4, "big") + signed
        checkpoint = note + "\n— %s %s\n" % (
            "synthetic-log", base64.b64encode(raw).decode("ascii"))

        self.entry = {
            "body": self.body_b64,
            "integratedTime": 1700000000,
            "logIndex": 123456,
            "logID": "ab" * 32,
            "verification": {
                "inclusionProof": {
                    "logIndex": self.index,
                    "treeSize": self.size,
                    "rootHash": self.root.hex(),
                    "hashes": [item.hex() for item in self.path],
                    "checkpoint": checkpoint,
                },
            },
        }
        bundle = log.signed_entry_timestamp_bundle(self.entry)
        timestamp = log.p256_sign(self.log_scalar, log.jcs_canonicalize(bundle))
        self.entry["verification"]["signedEntryTimestamp"] = base64.b64encode(
            timestamp).decode("ascii")

    def report(self, anchor_bytes: bytes | None = None):
        report = ap.Report()
        ap._verify_publication(anchor_bytes or self.anchor_bytes, self.entry,
                               self.log_key, report)
        return ap._finish(report)


# --- the library ------------------------------------------------------------

def test_p256_signature_round_trip():
    scalar = _scalar("ovc10-round-trip")
    point = log.public_point_from_scalar(scalar)
    message = b"the message that is signed"
    signature = log.p256_sign(scalar, message)
    assert log.p256_verify(point, message, signature) is True


def test_p256_signature_rejects_a_changed_message():
    scalar = _scalar("ovc10-changed-message")
    point = log.public_point_from_scalar(scalar)
    signature = log.p256_sign(scalar, b"the message that is signed")
    assert log.p256_verify(point, b"another message", signature) is False


def test_p256_signature_rejects_a_changed_digest():
    scalar = _scalar("ovc10-changed-digest")
    point = log.public_point_from_scalar(scalar)
    digest = hashlib.sha256(b"the bytes").digest()
    signature = log.p256_sign(scalar, b"the bytes")
    other = hashlib.sha256(b"other bytes").digest()
    assert log.p256_verify_digest(point, digest, signature) is True
    assert log.p256_verify_digest(point, other, signature) is False


def test_private_scalar_is_read_back_from_the_pem():
    scalar = _scalar("ovc10-private-pem")
    assert log.private_scalar_from_pem(_private_pem(scalar)) == scalar


def test_public_point_is_derived_from_the_scalar():
    scalar = _scalar("ovc10-public-point")
    point = log.public_point_from_scalar(scalar)
    assert log.public_point_from_scalar(scalar) == point


def test_inclusion_proof_reaches_the_root_of_an_independent_tree():
    synthetic = Synthetic()
    recomputed = log.root_from_inclusion_proof(
        synthetic.index, synthetic.size,
        log.hash_leaf(log.jcs_canonicalize(json.loads(
            base64.b64decode(synthetic.body_b64).decode("utf-8")))),
        synthetic.path)
    assert recomputed == synthetic.root


def test_inclusion_proof_rejects_a_wrong_length():
    synthetic = Synthetic()
    with pytest.raises(log.LogError):
        log.root_from_inclusion_proof(synthetic.index, synthetic.size,
                                      log.hash_leaf(b"x"), synthetic.path[:-1])


def test_inclusion_proof_rejects_an_index_beyond_the_tree():
    synthetic = Synthetic()
    with pytest.raises(log.LogError):
        log.root_from_inclusion_proof(synthetic.size, synthetic.size,
                                      log.hash_leaf(b"x"), synthetic.path)


def test_canonical_json_does_not_depend_on_the_key_order():
    first = log.jcs_canonicalize({"b": 1, "a": "x", "c": [1, 2]})
    second = log.jcs_canonicalize({"c": [1, 2], "a": "x", "b": 1})
    assert first == second


def test_signed_note_without_a_signature_is_refused():
    with pytest.raises(log.LogError):
        log.parse_signed_note("origin\n1\nAAAA\n")


def test_checkpoint_yields_the_origin_the_size_and_the_root():
    synthetic = Synthetic()
    checkpoint = log.parse_checkpoint(
        synthetic.entry["verification"]["inclusionProof"]["checkpoint"])
    assert checkpoint["origin"] == "synthetic-log"
    assert checkpoint["size"] == synthetic.size
    assert checkpoint["root_hash"] == synthetic.root


# --- the synthetic publication ---------------------------------------------

def test_a_synthetic_publication_verifies():
    synthetic = Synthetic()
    result = synthetic.report()
    assert result["status"] == "MATCH", result["findings"]
    assert result["checks"]["anchor_digest_matches_entry"] is True
    assert result["checks"]["publisher_signature"] is True
    assert result["checks"]["inclusion_proof"] is True
    assert result["checks"]["checkpoint_signature"] is True
    assert result["checks"]["checkpoint_root"] is True
    assert result["checks"]["signed_entry_timestamp"] is True


def test_tampered_anchor_bytes_are_detected():
    synthetic = Synthetic()
    result = synthetic.report(ANCHOR_TEXT + b" ")
    assert result["status"] == "MISMATCH"
    assert result["checks"]["anchor_digest_matches_entry"] is False
    assert any("ANCHOR_DIGEST_DIFFERS_FROM_ENTRY" in item
               for item in result["findings"])


def test_tampered_publisher_signature_is_detected():
    synthetic = Synthetic()
    spec = json.loads(base64.b64decode(synthetic.body_b64).decode("utf-8"))
    raw = bytearray(base64.b64decode(spec["spec"]["signature"]["content"]))
    raw[-1] ^= 0x01
    spec["spec"]["signature"]["content"] = base64.b64encode(
        bytes(raw)).decode("ascii")
    synthetic.entry["body"] = base64.b64encode(
        log.jcs_canonicalize(spec)).decode("ascii")
    result = synthetic.report()
    assert result["status"] == "MISMATCH"
    assert result["checks"]["publisher_signature"] is False


def test_tampered_inclusion_proof_is_detected():
    synthetic = Synthetic()
    proof = synthetic.entry["verification"]["inclusionProof"]
    proof["hashes"][0] = "00" * 32
    result = synthetic.report()
    assert result["status"] == "MISMATCH"
    assert result["checks"]["inclusion_proof"] is False


def test_tampered_checkpoint_signature_is_detected():
    synthetic = Synthetic()
    proof = synthetic.entry["verification"]["inclusionProof"]
    checkpoint = proof["checkpoint"]
    head, _, tail = checkpoint.rpartition(" ")
    altered = bytearray(base64.b64decode(tail))
    altered[-1] ^= 0x01
    proof["checkpoint"] = head + " " + base64.b64encode(bytes(altered)).decode("ascii")
    result = synthetic.report()
    assert result["status"] == "MISMATCH"
    assert result["checks"]["checkpoint_signature"] is False


def test_a_checkpoint_signed_by_another_key_is_detected():
    synthetic = Synthetic()
    other = log.public_key_from_pem(_public_pem(_scalar("ovc10-other-log")))
    report = ap.Report()
    ap._verify_publication(synthetic.anchor_bytes, synthetic.entry, other, report)
    result = ap._finish(report)
    assert result["status"] == "MISMATCH"
    assert result["checks"]["checkpoint_signature"] is False


def test_tampered_signed_entry_timestamp_is_detected():
    synthetic = Synthetic()
    verification = synthetic.entry["verification"]
    raw = bytearray(base64.b64decode(verification["signedEntryTimestamp"]))
    raw[-1] ^= 0x01
    verification["signedEntryTimestamp"] = base64.b64encode(
        bytes(raw)).decode("ascii")
    result = synthetic.report()
    assert result["status"] == "MISMATCH"
    assert result["checks"]["signed_entry_timestamp"] is False


def test_an_entry_without_a_publisher_signature_is_detected():
    synthetic = Synthetic()
    spec = json.loads(base64.b64decode(synthetic.body_b64).decode("utf-8"))
    spec["spec"]["signature"]["content"] = ""
    synthetic.entry["body"] = base64.b64encode(
        log.jcs_canonicalize(spec)).decode("ascii")
    result = synthetic.report()
    assert result["status"] == "MISMATCH"
    assert result["checks"]["publisher_signature"] is False


def test_the_report_states_no_verdict_it_cannot_support():
    synthetic = Synthetic()
    result = synthetic.report()
    assert result["engineering_validity"] == "NOT_JUDGED"
    assert result["publisher_trust"] == "NOT_JUDGED"
    assert result["review_status"] == "NOT_REVIEWED"
    assert "PASS" not in result["status"]


# --- the published record of this repository --------------------------------

def _published_record() -> dict:
    return json.loads((ROOT / RECORD_REL).read_text(encoding="utf-8"))


def test_the_published_publisher_key_is_the_one_the_record_names():
    record = _published_record()
    key = log.public_key_from_pem(
        (ROOT / PUBLIC_KEY_REL).read_text(encoding="utf-8"))
    assert key["fingerprint"] == record["publisher"]["public_key_fingerprint"]
    assert record["publisher"]["public_key_file_sha256"] == hashlib.sha256(
        (ROOT / PUBLIC_KEY_REL).read_bytes()).hexdigest()


def test_the_published_signature_covers_the_published_digest():
    record = _published_record()
    key = log.public_key_from_pem(
        (ROOT / PUBLIC_KEY_REL).read_text(encoding="utf-8"))
    signature = base64.b64decode(record["publisher"]["signature"])
    digest = bytes.fromhex(record["anchor"]["sha256"])
    assert log.p256_verify_digest(key["point"], digest, signature) is True


def test_the_published_carrier_is_independent_of_the_repositories():
    record = _published_record()
    host = vap._host(record["anchor"]["carrier"]["url"])
    assert host not in vap.REPOSITORY_HOSTS
    assert record["anchor"]["carrier"]["url"].startswith("https://")


def test_the_published_record_matches_the_published_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / SCHEMA_REL).read_text(encoding="utf-8"))
    jsonschema.validate(_published_record(), schema)


def test_the_published_bundle_manifest_matches_the_published_files():
    manifest = json.loads((ROOT / BUNDLE_MANIFEST_REL).read_text(encoding="utf-8"))
    for relative, digest in manifest["entry_points"].items():
        path = ROOT / relative
        assert path.is_file(), relative
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, relative


def test_the_internal_check_accepts_the_published_record():
    status, findings = vap.check_offline(ROOT / RECORD_REL, ROOT / PUBLIC_KEY_REL)
    assert status == "MATCH", findings


# --- the publisher side -----------------------------------------------------

def test_the_publisher_refuses_an_anchor_inside_the_repository():
    inside = ROOT / "reports" / "release" / "_tmp_anchor_inside.json"
    inside.write_bytes(ANCHOR_TEXT)
    try:
        with pytest.raises(RuntimeError) as failure:
            pub.publish(inside, ROOT / PUBLIC_KEY_REL, ROOT / PUBLIC_KEY_REL,
                        "paste.rs", pub.DEFAULT_LOG_BASE, ROOT / RECORD_REL, "",
                        dry_run=True)
        assert "ANCHOR_INSIDE_THE_REPOSITORY" in str(failure.value)
    finally:
        inside.unlink()


def test_the_dry_run_of_the_publisher_publishes_nothing(tmp_path):
    anchor = tmp_path / "external-anchor.json"
    anchor.write_bytes(ANCHOR_TEXT)
    scalar = _scalar("ovc10-dry-run")
    key = tmp_path / "publisher-ec-p256.pem"
    key.write_text(_private_pem(scalar), encoding="utf-8")
    certificate = tmp_path / "publisher-public.pem"
    certificate.write_text(_public_pem(scalar), encoding="utf-8")
    out = tmp_path / "publication.json"
    result = pub.publish(anchor, key, certificate, "paste.rs",
                         pub.DEFAULT_LOG_BASE, out, "synthetic", dry_run=True)
    assert result["dry_run"] is True
    assert not out.exists()
    assert result["anchor_sha256"] == hashlib.sha256(ANCHOR_TEXT).hexdigest()
