"""OVC-11A offline anchor publication bundle tests (synthetic, offline).

A third party reads the proof bundle of a published anchor without holding any
internal credential and without a network. These tests exercise that path: a
synthetic transparency log, a synthetic publisher key, a synthetic log entry
and a synthetic certificate chain are built here, and the verifier is asked to
confirm them. Every negative case changes exactly one element, so a check that
stops working is visible rather than silent.

The bundle that this repository publishes is checked as well: its files have
to agree with the manifest, its manifest has to agree with the schema, the
consistency proof has to be recomputed and the time stamp of the third party
has to verify offline against the certificate that the bundle carries.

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
import anchor_bundle as ab  # noqa: E402
import bundle_schema  # noqa: E402
import transparency_log as log  # noqa: E402
import verify_anchor_bundle as vab  # noqa: E402

BUNDLE_REL = "reports/release/anchor-publication"
SCHEMA_REL = "verify/anchor-bundle.schema.json"

OID_EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")
OID_PRIME256V1 = bytes.fromhex("06082a8648ce3d030107")
OID_ECDSA_SHA256 = bytes.fromhex("06082a8648ce3d040302")
OID_COMMON_NAME = bytes.fromhex("0603550403")

ANCHOR_TEXT = b'{"anchor_schema":"OV-EXTERNAL-ANCHOR-2","publisher":"synthetic"}'


# --- synthetic key material -------------------------------------------------

def _scalar(seed_text: str) -> int:
    seed = hashlib.sha256(seed_text.encode("utf-8")).digest()
    return int.from_bytes(seed, "big") % (log.ORDER - 1) + 1


def _spki_der(point) -> bytes:
    algorithm = log.der_element(0x30, OID_EC_PUBLIC_KEY + OID_PRIME256V1)
    body = b"\x00\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
    return log.der_element(0x30, algorithm + log.der_element(0x03, body))


def _name(common_name: str) -> bytes:
    attribute = log.der_element(0x30, OID_COMMON_NAME
                                + log.der_element(0x0C, common_name.encode("utf-8")))
    return log.der_element(0x30, log.der_element(0x31, attribute))

def _validity() -> bytes:
    return log.der_element(0x30, log.der_element(0x17, b"260101000000Z")
                           + log.der_element(0x17, b"360101000000Z"))


def _certificate(subject_cn: str, issuer_cn: str, issuer_scalar: int,
                 subject_point, serial: int) -> bytes:
    """A minimal X.509 certificate, signed by the issuer key."""
    tbs = log.der_element_long(0x30, b"".join([
        log.der_element_long(0xA0, log.der_element_long(0x02, b"\x02")),
        log.der_element_long(0x02, serial.to_bytes((serial.bit_length() + 7) // 8 or 1, "big")),
        log.der_element_long(0x30, OID_ECDSA_SHA256),
        _name(issuer_cn),
        _validity(),
        _name(subject_cn),
        _spki_der(subject_point),
    ]))
    signature = log.p256_sign(issuer_scalar, tbs)
    return log.der_element_long(0x30, tbs + log.der_element_long(0x30, OID_ECDSA_SHA256)
                                 + log.der_element_long(0x03, b"\x00" + signature))


# --- synthetic Merkle tree --------------------------------------------------

def _split_point(size: int) -> int:
    point = 1
    while point < size:
        point <<= 1
    return point >> 1


def _tree_root(leaves) -> bytes:
    """The root of a tree of the given leaves, as RFC 6962 defines it."""
    if len(leaves) == 1:
        return leaves[0]
    point = _split_point(len(leaves))
    return log.hash_children(_tree_root(leaves[:point]), _tree_root(leaves[point:]))


def _audit_path(index: int, leaves):
    """The Merkle path of a leaf, as RFC 6962 defines it."""
    if index == 0:
        return []
    point = _split_point(len(leaves))
    if index < point:
        return _audit_path(index, leaves[:point]) + [_tree_root(leaves[point:])]
    return _audit_path(index - point, leaves[point:]) + [_tree_root(leaves[:point])]


# --- the synthetic bundle ---------------------------------------------------

def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def _write_json(path: Path, payload) -> None:
    _write(path, json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def _build_bundle(directory: Path) -> dict:
    """Build a bundle that is self consistent, without a time stamp."""
    directory.mkdir(parents=True, exist_ok=True)
    publisher_scalar = _scalar("publisher")
    log_scalar = _scalar("log")
    authority_scalar = _scalar("authority")
    publisher_point = log.public_point_from_scalar(publisher_scalar)
    log_point = log.public_point_from_scalar(log_scalar)
    authority_point = log.public_point_from_scalar(authority_scalar)
    publisher_spki = _spki_der(publisher_point)
    log_spki = _spki_der(log_point)
    log_id = hashlib.sha256(log_spki).hexdigest()

    publisher_certificate = _certificate("Synthetic Publisher", "Synthetic Publisher",
                                         publisher_scalar, publisher_point, 1)
    authority_root = _certificate("Synthetic Authority Root", "Synthetic Authority Root",
                                  authority_scalar, authority_point, 2)
    authority_leaf = _certificate("Synthetic Time Stamp Authority",
                                  "Synthetic Authority Root", authority_scalar,
                                  authority_point, 3)

    anchor_digest = hashlib.sha256(ANCHOR_TEXT).hexdigest()
    signature = log.p256_sign(publisher_scalar, ANCHOR_TEXT)
    signature_b64 = base64.b64encode(signature).decode("ascii")

    spec = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": anchor_digest}},
            "signature": {"content": signature_b64, "format": "x509",
                          "publicKey": {"content": base64.b64encode(publisher_certificate)
                                        .decode("ascii")}},
        },
    }
    body_raw = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body_b64 = base64.b64encode(body_raw).decode("ascii")

    leaves = [log.hash_leaf(b"leaf-0"), log.hash_leaf(body_raw), log.hash_leaf(b"leaf-2")]
    root = _tree_root(leaves)
    path = _audit_path(1, leaves)
    root_b64 = base64.b64encode(root).decode("ascii")
    note = "synthetic.log - 1\n3\n%s\n" % root_b64
    checkpoint_signature = log.p256_sign(log_scalar, note.encode("utf-8"))
    key_hint = hashlib.sha256(log_spki).digest()[:4]
    checkpoint = note + "\n— synthetic.log %s\n" % base64.b64encode(
        key_hint + checkpoint_signature).decode("ascii")

    entry = {
        "body": body_b64,
        "integratedTime": 1700000000,
        "logID": log_id,
        "logIndex": 1,
        "verification": {
            "inclusionProof": {
                "hashes": [item.hex() for item in path],
                "logIndex": 1,
                "treeSize": 3,
                "rootHash": root.hex(),
                "checkpoint": checkpoint,
            },
            "signedEntryTimestamp": "",
        },
    }
    canonical = log.jcs_canonicalize(log.signed_entry_timestamp_bundle(entry))
    entry["verification"]["signedEntryTimestamp"] = base64.b64encode(
        log.p256_sign(log_scalar, canonical)).decode("ascii")

    _write_json(directory / "anchor-digest.json", {
        "anchor_schema": "OV-EXTERNAL-ANCHOR-2",
        "sha256": anchor_digest,
        "size_bytes": len(ANCHOR_TEXT),
        "carrier": {"kind": "public-https-object", "name": "synthetic",
                    "url": "https://example.invalid/anchor"},
        "note": "The bytes of the anchor are not part of this bundle.",
    })
    _write_json(directory / "published-tree-head.json", {
        "tree_size": 1,
        "root_hash": hashlib.sha256(b"synthetic-root-one").hexdigest(),
        "checkpoint_sha256": hashlib.sha256(b"synthetic-checkpoint-one").hexdigest(),
        "published_at": "2024-01-01T00:00:00+00:00",
        "note": "The state of the log at the moment of the publication.",
    })
    _write_json(directory / "rekor-entry.json", entry)
    _write_json(directory / "inclusion-proof.json", {
        "hashes": [item.hex() for item in path],
        "log_index": 1,
        "tree_size": 3,
        "root_hash": root.hex(),
        "checkpoint": checkpoint,
        "note": "The Merkle path of the entry in the tree of the log.",
    })
    _write(directory / "checkpoint.txt", checkpoint)
    _write(directory / "checkpoint-public-key", log.pem_text(log_spki, "PUBLIC KEY"))
    _write(directory / "publisher-certificate.pem", log.pem_text(publisher_certificate))
    _write(directory / "publisher-signature", signature_b64 + "\n")
    _write_json(directory / "consistency-proof.json", {
        "requested": {"first_size": 1, "last_size": 3},
        "source": "https://synthetic.invalid/api/v1/log/proof",
        "hashes": [],
        "status": "UNAVAILABLE",
        "note": "A synthetic log has no consistency proof to give.",
    })
    for name in ("timestamp-proof.json", "publisher-key-timestamp.json"):
        _write_json(directory / name, {
            "mechanism": "rfc3161",
            "authority": "https://synthetic.invalid/tsr",
            "status": "UNAVAILABLE",
            "reason": "NO_TIME_STAMP_AUTHORITY_IN_THIS_FIXTURE",
        })
    _write(directory / "timestamp-authority-certificate.pem", log.pem_text(authority_leaf))
    _write(directory / "timestamp-authority-root.pem", log.pem_text(authority_root))

    files = {}
    for name in sorted(item.name for item in directory.iterdir()):
        raw = (directory / name).read_bytes()
        files[name] = {"sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}
    manifest = {
        "bundle_schema": "OV-ANCHOR-PUBLICATION-BUNDLE-1",
        "bundle_version": "1.0.0",
        "verification_profile_version": "OV-ANCHOR-VERIFICATION-PROFILE-1",
        "log_api_generation": "v1",
        "entry_format_version": "hashedrekord/v0.0.1",
        "checkpoint_format_version": "signed-note/v1",
        "timestamp_mechanism": "rfc3161",
        "timestamp_authority": {
            "name": "synthetic",
            "timestamp_endpoint": "https://synthetic.invalid/tsr",
            "certificate_sha256": hashlib.sha256(authority_leaf).hexdigest(),
            "root_certificate_sha256": hashlib.sha256(authority_root).hexdigest(),
            "certificate_chain_verified": True,
            "independent_authorities": 1,
            "note": "A synthetic authority.",
        },
        "anchor": {"sha256": anchor_digest, "size_bytes": len(ANCHOR_TEXT)},
        "publisher": {
            "identity": "Synthetic Publisher",
            "public_key_kind": "certificate",
            "public_key_fingerprint": hashlib.sha256(publisher_spki).hexdigest(),
            "public_key_sha256": hashlib.sha256(publisher_spki).hexdigest(),
            "signature_algorithm": "ecdsa-p256-sha256",
            "signature_scope": "anchor-bytes",
        },
        "transparency_log": {
            "name": "synthetic",
            "base_url": "https://synthetic.invalid",
            "entry_uuid": "a" * 64,
            "entry_url": "https://synthetic.invalid/api/v1/log/entries/" + "a" * 64,
            "log_id": log_id,
            "integrated_time": 1700000000,
            "integrated_time_utc": "2023-11-14T22:13:20+00:00",
            "log_public_key_sha256": log_id,
        },
        "files": files,
        "note": "A synthetic bundle.",
    }
    _write_json(directory / "bundle-manifest.json", manifest)
    return manifest


def _rewrite_manifest(directory: Path) -> None:
    """Recompute the digests of the files and write the manifest again."""
    manifest = json.loads((directory / "bundle-manifest.json").read_text(encoding="utf-8"))
    files = {}
    for name in sorted(item.name for item in directory.iterdir()):
        if name == "bundle-manifest.json":
            continue
        raw = (directory / name).read_bytes()
        files[name] = {"sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}
    manifest["files"] = files
    _write_json(directory / "bundle-manifest.json", manifest)


# --- the synthetic bundle ----------------------------------------------------

def test_synthetic_bundle_holds_its_own_evidence(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    # The bytes of the anchor are outside the bundle, so they are supplied here.
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "INDETERMINATE"
    # Everything that the synthetic bundle can answer is answered.
    for name in ("anchor_digest_matches_bundle", "bundle_files_intact",
                 "entry_body_readable", "entry_commits_to_anchor",
                 "entry_carries_the_publisher_signature", "inclusion_proof",
                 "checkpoint_signature", "checkpoint_root", "checkpoint_size",
                 "signed_entry_timestamp", "publisher_signature",
                 "timestamp_certificate_chain"):
        assert report["checks"][name] is True, name
    # The time proof of a synthetic bundle is not there, and that is an open
    # state and not a failure.
    assert report["checks"]["timestamp_proof"] is None
    assert report["checks"]["publisher_key_timestamp"] is None
    assert report["checks"]["consistency_proof"] is None
    assert report["engineering_validity"] == "NOT_JUDGED"
    assert report["trust_verification_status"] == "NOT_JUDGED"
    assert report["publisher_trust"] == "NOT_JUDGED"


def test_synthetic_bundle_detects_tampered_anchor_bytes(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT + b" ")
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["anchor_digest_matches_bundle"] is False


def test_synthetic_bundle_detects_a_tampered_file(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    (directory / "inclusion-proof.json").write_text("{}\n", encoding="utf-8")
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["bundle_files_intact"] is False


def test_synthetic_bundle_detects_a_wrong_publisher_signature(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    other = log.p256_sign(_scalar("someone-else"), ANCHOR_TEXT)
    (directory / "publisher-signature").write_text(
        base64.b64encode(other).decode("ascii") + "\n", encoding="utf-8")
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["publisher_signature"] is False


def test_synthetic_bundle_detects_a_wrong_inclusion_proof(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    entry = json.loads((directory / "rekor-entry.json").read_text(encoding="utf-8"))
    entry["verification"]["inclusionProof"]["hashes"] = ["00" * 32]
    _write_json(directory / "rekor-entry.json", entry)
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["inclusion_proof"] is False


def test_synthetic_bundle_detects_a_wrong_checkpoint(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    checkpoint = (directory / "checkpoint.txt").read_text(encoding="utf-8")
    (directory / "checkpoint.txt").write_text(
        checkpoint.replace("\n3\n", "\n4\n"), encoding="utf-8")
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["checkpoint_signature"] is False


def test_synthetic_bundle_detects_an_entry_that_commits_to_another_anchor(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    entry = json.loads((directory / "rekor-entry.json").read_text(encoding="utf-8"))
    spec = json.loads(base64.b64decode(entry["body"]).decode("utf-8"))
    spec["spec"]["data"]["hash"]["value"] = "11" * 32
    entry["body"] = base64.b64encode(
        json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")).decode("ascii")
    _write_json(directory / "rekor-entry.json", entry)
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["entry_commits_to_anchor"] is False


def test_synthetic_bundle_refuses_an_unknown_format_version(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    manifest = json.loads((directory / "bundle-manifest.json").read_text(encoding="utf-8"))
    manifest["log_api_generation"] = "v2"
    _write_json(directory / "bundle-manifest.json", manifest)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "BLOCKED"
    assert any("BUNDLE_FORMAT_UNSUPPORTED" in finding for finding in report["findings"])


def test_synthetic_bundle_leaves_a_consistency_proof_open(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    consistency = json.loads((directory / "consistency-proof.json").read_text(encoding="utf-8"))
    consistency["status"] = "NOT_VERIFIABLE"
    _write_json(directory / "consistency-proof.json", consistency)
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "INDETERMINATE"
    assert report["checks"]["consistency_proof"] is None


def test_synthetic_bundle_refuses_a_consistency_proof_that_does_not_hold(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    consistency = json.loads((directory / "consistency-proof.json").read_text(encoding="utf-8"))
    consistency["status"] = "VALID"
    consistency["hashes"] = ["00" * 32]
    _write_json(directory / "consistency-proof.json", consistency)
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    # A proof that is claimed to hold and does not hold is a mismatch, not an
    # open state: the bundle says one thing and holds another.
    assert report["status"] == "MISMATCH"
    assert report["checks"]["consistency_proof"] is False


def test_synthetic_bundle_detects_a_tampered_authority_certificate(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    (tmp_path / "anchor.json").write_bytes(ANCHOR_TEXT)
    # The certificate of the authority is changed, and the digest that the
    # manifest gives it is corrected, so that only the signature of the issuer
    # over the certificate can find the change.
    certificate = (directory / "timestamp-authority-certificate.pem").read_text(encoding="utf-8")
    der = bytearray(log.pem_body(certificate))
    der[len(der) // 2] ^= 0x01
    (directory / "timestamp-authority-certificate.pem").write_text(
        log.pem_text(bytes(der)), encoding="utf-8")
    manifest = json.loads((directory / "bundle-manifest.json").read_text(encoding="utf-8"))
    manifest["timestamp_authority"]["certificate_sha256"] = hashlib.sha256(bytes(der)).hexdigest()
    _write_json(directory / "bundle-manifest.json", manifest)
    _rewrite_manifest(directory)
    report = ab.verify(directory, tmp_path / "anchor.json")
    assert report["status"] == "MISMATCH"
    assert report["checks"]["timestamp_certificate_chain"] is False


def test_synthetic_bundle_matches_the_schema(tmp_path):
    directory = tmp_path / "bundle"
    _build_bundle(directory)
    manifest = json.loads((directory / "bundle-manifest.json").read_text(encoding="utf-8"))
    schema = json.loads((ROOT / SCHEMA_REL).read_text(encoding="utf-8"))
    assert bundle_schema.validate(manifest, schema) == []


# --- the bundle that this repository publishes -------------------------------

@pytest.fixture(scope="module")
def published_bundle() -> Path:
    directory = ROOT / BUNDLE_REL
    if not (directory / "bundle-manifest.json").is_file():
        pytest.skip("the published bundle is not in this checkout")
    return directory


def test_published_bundle_is_intact(published_bundle):
    status, findings = vab.check_integrity(published_bundle, ROOT / SCHEMA_REL,
                                           ROOT / "reports/release/anchor-publication.json")
    assert status == "MATCH", findings


def test_published_bundle_holds_a_consistency_proof_that_is_recomputed(published_bundle):
    status, findings = vab.check_consistency(published_bundle)
    assert status == "MATCH", findings


def test_published_bundle_matches_the_schema(published_bundle):
    manifest = json.loads((published_bundle / "bundle-manifest.json").read_text(encoding="utf-8"))
    schema = json.loads((ROOT / SCHEMA_REL).read_text(encoding="utf-8"))
    assert bundle_schema.validate(manifest, schema) == []


def test_published_time_stamp_verifies_offline(published_bundle):
    payload = json.loads((published_bundle / "timestamp-proof.json").read_text(encoding="utf-8"))
    assert payload.get("status") == "OBTAINED"
    token = base64.b64decode(payload["token_der_base64"])
    leaf = log.pem_body((published_bundle / "timestamp-authority-certificate.pem")
                        .read_text(encoding="utf-8"))
    root = log.pem_body((published_bundle / "timestamp-authority-root.pem")
                        .read_text(encoding="utf-8"))
    digest = bytes.fromhex(payload["imprint"])
    holds, reason = log.verify_timestamp_token(token, digest, leaf, root)
    assert holds, reason


def test_published_time_stamp_detects_a_tampered_token(published_bundle):
    payload = json.loads((published_bundle / "timestamp-proof.json").read_text(encoding="utf-8"))
    token = bytearray(base64.b64decode(payload["token_der_base64"]))
    token[-1] ^= 0x01
    leaf = log.pem_body((published_bundle / "timestamp-authority-certificate.pem")
                        .read_text(encoding="utf-8"))
    root = log.pem_body((published_bundle / "timestamp-authority-root.pem")
                        .read_text(encoding="utf-8"))
    digest = bytes.fromhex(payload["imprint"])
    holds, reason = log.verify_timestamp_token(bytes(token), digest, leaf, root)
    assert not holds
    assert reason == "TIMESTAMP_SIGNATURE_INVALID"


def test_published_time_stamp_refuses_another_certificate(published_bundle):
    payload = json.loads((published_bundle / "timestamp-proof.json").read_text(encoding="utf-8"))
    token = base64.b64decode(payload["token_der_base64"])
    # The certificate of the issuer is not the certificate of the signer.
    root = log.pem_body((published_bundle / "timestamp-authority-root.pem")
                        .read_text(encoding="utf-8"))
    digest = bytes.fromhex(payload["imprint"])
    holds, reason = log.verify_timestamp_token(token, digest, root, root)
    assert not holds
    assert reason == "TIMESTAMP_SIGNER_DOES_NOT_MATCH_THE_CERTIFICATE"


def test_published_time_stamp_refuses_a_digest_that_it_does_not_cover(published_bundle):
    payload = json.loads((published_bundle / "timestamp-proof.json").read_text(encoding="utf-8"))
    token = base64.b64decode(payload["token_der_base64"])
    leaf = log.pem_body((published_bundle / "timestamp-authority-certificate.pem")
                        .read_text(encoding="utf-8"))
    root = log.pem_body((published_bundle / "timestamp-authority-root.pem")
                        .read_text(encoding="utf-8"))
    other = hashlib.sha256(b"another-artifact").digest()
    holds, reason = log.verify_timestamp_token(token, other, leaf, root)
    assert not holds
    assert reason == "TIMESTAMP_IMPRINT_MISMATCH"
