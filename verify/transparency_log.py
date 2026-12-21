# -*- coding: utf-8 -*-
"""OVC-10: primitives for a public transparency log, standard library only.

This module is the cryptographic and parsing half of the external anchor
publication check. It is deliberately self-contained: a verifier installs
nothing, reads no credential and sends no credential.

What it implements, and why each piece is needed:

  ECDSA over the NIST P-256 curve
    The publisher signs the SHA-256 digest of the external anchor. A verifier
    recomputes that digest from the anchor bytes and checks the signature, so
    the publisher identity is carried by the anchor itself and not by a
    name that somebody typed.

  DER and PEM reading
    A transparency log stores a detached signature and a public key in PEM or
    DER form. The verifier has to read both, including the public key that
    is carried inside an X.509 certificate.

  RFC 6962 Merkle hashing
    The inclusion proof of a log entry is a Merkle audit path. The path is
    split into an inner part and a border part; the inner part follows the
    bits of the leaf index, the border part consists of left siblings only.
    Treating the whole path as one kind of sibling is the classic way to
    compute a wrong root and report it as a mismatch.

  JCS canonicalization
    The signed entry timestamp covers a canonical JSON bundle. The canonical
    form is the one of RFC 8785, not the one of a language default.

  Signed note parsing
    A signed checkpoint is a note plus signature lines. The first four bytes
    of a signature line are the first four bytes of the SHA-256 digest of the
    signer public key, which binds a signature line to a key.

Statuses are never invented here: this module reports facts and raises on
malformed input. It states nothing about engineering validity, physical
safety, regulatory compliance or the trustworthiness of the publisher.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.error
import urllib.request

# --- NIST P-256 (secp256r1) -------------------------------------------------

FIELD_PRIME = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
CURVE_A = FIELD_PRIME - 3
CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
BASE_X = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
BASE_Y = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
DIGEST_SIZE = 32

USER_AGENT = "oceanverify-anchor-publication-verifier"


class LogError(Exception):
    """A transparency log artefact cannot be read or does not verify."""


# --- Field arithmetic -------------------------------------------------------

def _inverse(value: int, modulus: int) -> int:
    return pow(value, -1, modulus)


def _point_add(first, second):
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2 and (y1 + y2) % FIELD_PRIME == 0:
        return None
    if first == second:
        slope = (3 * x1 * x1 + CURVE_A) * _inverse(2 * y1, FIELD_PRIME) % FIELD_PRIME
    else:
        slope = (y2 - y1) * _inverse(x2 - x1, FIELD_PRIME) % FIELD_PRIME
    x3 = (slope * slope - x1 - x2) % FIELD_PRIME
    y3 = (slope * (x1 - x3) - y1) % FIELD_PRIME
    return (x3, y3)


def _point_multiply(scalar: int, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _on_curve(point) -> bool:
    if point is None:
        return False
    x, y = point
    if not (0 <= x < FIELD_PRIME and 0 <= y < FIELD_PRIME):
        return False
    left = (y * y) % FIELD_PRIME
    right = (x * x * x + CURVE_A * x + CURVE_B) % FIELD_PRIME
    return left == right


def public_point_from_scalar(private_scalar: int):
    """The public point of a private scalar.

    A verifier that receives a key in the PEM form does not need this. It is
    for the other direction: deriving the public key of a key that is being
    generated, so that a key and its published form can be checked against
    each other without a second implementation of the curve.
    """
    if not 1 <= private_scalar < ORDER:
        raise LogError("SCALAR_OUT_OF_RANGE")
    point = _point_multiply(private_scalar, (BASE_X, BASE_Y))
    if point is None or not _on_curve(point):
        raise LogError("SCALAR_WITHOUT_A_PUBLIC_POINT")
    return point


# --- DER and PEM ------------------------------------------------------------

def der_read(data: bytes, pos: int):
    """Read one DER element; return (tag, content, next position)."""
    if pos >= len(data):
        raise LogError("DER_TRUNCATED")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise LogError("DER_TRUNCATED")
    length = data[pos]
    pos += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or pos + count > len(data):
            raise LogError("DER_TRUNCATED")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise LogError("DER_TRUNCATED")
    return tag, data[pos:pos + length], pos + length


def der_signature_integers(signature: bytes):
    """The two integers of a DER encoded ECDSA signature."""
    tag, content, _ = der_read(signature, 0)
    if tag != 0x30:
        raise LogError("SIGNATURE_NOT_A_SEQUENCE")
    out = []
    pos = 0
    while pos < len(content):
        item_tag, item, pos = der_read(content, pos)
        if item_tag != 0x02:
            raise LogError("SIGNATURE_ELEMENT_NOT_AN_INTEGER")
        out.append(int.from_bytes(item, "big"))
    if len(out) != 2:
        raise LogError("SIGNATURE_INCOMPLETE")
    return out[0], out[1]


def der_encode_signature(r: int, s: int) -> bytes:
    """Encode an ECDSA signature as a DER SEQUENCE of two INTEGERs."""
    def encode_integer(value: int) -> bytes:
        raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return b"\x02" + bytes([len(raw)]) + raw

    body = encode_integer(r) + encode_integer(s)
    if len(body) > 127:
        raise LogError("SIGNATURE_TOO_LONG")
    return b"\x30" + bytes([len(body)]) + body


def pem_blocks(text: str):
    """The PEM blocks of a text; each block is (type, der bytes)."""
    blocks = []
    current_type = None
    current_lines = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("-----BEGIN ") and line.endswith("-----"):
            current_type = line[len("-----BEGIN "):-len("-----")].strip()
            current_lines = []
            continue
        if line.startswith("-----END ") and line.endswith("-----"):
            if current_type is not None:
                blocks.append((current_type, base64.b64decode("".join(current_lines))))
            current_type = None
            current_lines = []
            continue
        if current_type is not None:
            current_lines.append(line)
    return blocks


def pem_body(text: str) -> bytes:
    """The DER bytes of the first PEM block of a text."""
    blocks = pem_blocks(text)
    if not blocks:
        raise LogError("PEM_EMPTY")
    return blocks[0][1]


def der_element(tag: int, content: bytes) -> bytes:
    """Rebuild a complete DER element from a tag and its content."""
    if len(content) > 127:
        raise LogError("DER_ELEMENT_TOO_LONG")
    return bytes([tag, len(content)]) + content


def public_point_from_spki_content(content: bytes):
    """The public point of the content of a SubjectPublicKeyInfo."""
    pos = 0
    _, _, pos = der_read(content, pos)       # algorithm identifier
    _, bits, _ = der_read(content, pos)      # subject public key
    body = bits[1:]
    if not body or body[0] != 0x04:
        raise LogError("PUBLIC_KEY_NOT_UNCOMPRESSED")
    if len(body) != 1 + 2 * DIGEST_SIZE:
        raise LogError("PUBLIC_KEY_LENGTH")
    return (int.from_bytes(body[1:1 + DIGEST_SIZE], "big"),
            int.from_bytes(body[1 + DIGEST_SIZE:], "big"))


def public_point_from_spki(der: bytes):
    """The public point of a DER SubjectPublicKeyInfo."""
    _, content, _ = der_read(der, 0)
    return public_point_from_spki_content(content)


def certificate_public_key(der: bytes):
    """The (spki der, public point) of a DER X.509 certificate."""
    _, certificate, _ = der_read(der, 0)
    pos = 0
    _, body, pos = der_read(certificate, pos)
    inner = 0
    tag, _, inner = der_read(body, inner)
    if tag == 0xA0:
        # An explicit version field wraps the version integer; it is one
        # element, and the integer sits inside it.
        pass
    else:
        inner -= 1
    for _ in range(5):                        # serial, algorithm, issuer, validity, subject
        _, _, inner = der_read(body, inner)
    _, content, _ = der_read(body, inner)
    return der_element(0x30, content), public_point_from_spki_content(content)


def certificate_subject(der: bytes):
    """The common name of an X.509 certificate, when it carries one."""
    try:
        _, certificate, _ = der_read(der, 0)
        pos = 0
        _, body, pos = der_read(certificate, pos)
        inner = 0
        tag, _, inner = der_read(body, inner)
        if tag != 0xA0:
            inner -= 1
        for _ in range(4):                    # serial, algorithm, issuer, validity
            _, _, inner = der_read(body, inner)
        _, subject, _ = der_read(body, inner)
        names = []
        pos = 0
        while pos < len(subject):
            _, rdn, pos = der_read(subject, pos)
            inner = 0
            while inner < len(rdn):
                _, pair, inner = der_read(rdn, inner)
                oid_tag, oid, pair_pos = der_read(pair, 0)
                if oid_tag != 0x06:
                    continue
                value_tag, value, _ = der_read(pair, pair_pos)
                if oid == bytes([0x55, 0x04, 0x03]):   # common name
                    names.append(value.decode("utf-8", "replace"))
        return names[0] if names else ""
    except LogError:
        return ""


def public_key_fingerprint(spki_der: bytes) -> str:
    """The lower hex SHA-256 digest of a DER public key."""
    return hashlib.sha256(spki_der).hexdigest()


def public_key_hash(spki_der: bytes) -> int:
    """The key hint of a signed note: the first four digest bytes, big endian."""
    return int.from_bytes(hashlib.sha256(spki_der).digest()[:4], "big")


def public_key_from_pem(text: str):
    """The public key of a PEM public key or certificate.

    The result carries the point, the fingerprint of the key material, the
    key hint a signed note uses, the subject name of a certificate and the
    kind of the input. A certificate is accepted because a log entry carries
    the key of the publisher, and a certificate states a name as well.
    """
    blocks = pem_blocks(text)
    if not blocks:
        raise LogError("PEM_EMPTY")
    kind, der = blocks[0]
    if kind == "CERTIFICATE":
        spki, point = certificate_public_key(der)
        return {
            "kind": "certificate",
            "point": point,
            "fingerprint": hashlib.sha256(der).hexdigest(),
            "key_hint": public_key_hash(spki),
            "subject": certificate_subject(der),
            "spki": spki,
        }
    if kind == "PUBLIC KEY":
        spki = der
        return {
            "kind": "public-key",
            "point": public_point_from_spki(spki),
            "fingerprint": hashlib.sha256(spki).hexdigest(),
            "key_hint": public_key_hash(spki),
            "subject": "",
            "spki": spki,
        }
    raise LogError("PEM_UNSUPPORTED_TYPE:" + kind)


# --- ECDSA ------------------------------------------------------------------

def _deterministic_nonce(private_scalar: int, digest: bytes) -> int:
    """The RFC 6979 deterministic nonce of a private key and a digest."""
    half = DIGEST_SIZE
    x = private_scalar.to_bytes(half, "big")
    v = b"\x01" * half
    k = b"\x00" * half
    k = hmac.new(k, v + b"\x00" + x + digest, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + digest, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        candidate = b""
        while len(candidate) < half:
            v = hmac.new(k, v, hashlib.sha256).digest()
            candidate += v
        value = int.from_bytes(candidate[:half], "big")
        if 1 <= value < ORDER:
            return value
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def p256_verify_digest(point, digest: bytes, signature: bytes) -> bool:
    """Check an ECDSA signature over a digest under a P-256 public point.

    A digest is what an ECDSA signature covers. A verifier that holds the
    digest of an artifact but not the artifact itself can still check the
    signature over that digest.
    """
    try:
        r, s = der_signature_integers(signature)
    except LogError:
        return False
    if not (1 <= r < ORDER and 1 <= s < ORDER):
        return False
    if not _on_curve(point):
        return False
    value = int.from_bytes(digest, "big")
    weight = _inverse(s, ORDER)
    left = _point_multiply((value * weight) % ORDER, (BASE_X, BASE_Y))
    right = _point_multiply((r * weight) % ORDER, point)
    total = _point_add(left, right)
    if total is None:
        return False
    return total[0] % ORDER == r


def p256_verify(point, message: bytes, signature: bytes) -> bool:
    """Check an ECDSA signature over a message under a P-256 public point.

    The message is hashed with SHA-256; that digest is what an ECDSA
    signature covers. A log entry timestamp and a signed checkpoint are both
    signatures over a message, not over a digest, so the message is hashed
    here exactly once.
    """
    return p256_verify_digest(point, hashlib.sha256(message).digest(), signature)


def p256_sign(private_scalar: int, message: bytes) -> bytes:
    """Sign a message with a P-256 private key; the result is DER encoded.

    The nonce is derived deterministically from the private key and the
    digest, so the same message produces the same signature.
    """
    if not (1 <= private_scalar < ORDER):
        raise LogError("PRIVATE_KEY_OUT_OF_RANGE")
    digest = hashlib.sha256(message).digest()
    value = int.from_bytes(digest, "big")
    nonce = _deterministic_nonce(private_scalar, digest)
    point = _point_multiply(nonce, (BASE_X, BASE_Y))
    if point is None:
        raise LogError("SIGNATURE_NONCE_FAILED")
    r = point[0] % ORDER
    s = (_inverse(nonce, ORDER) * (value + r * private_scalar)) % ORDER
    if s > ORDER // 2:
        s = ORDER - s
    if r == 0 or s == 0:
        raise LogError("SIGNATURE_DEGENERATE")
    return der_encode_signature(r, s)


def private_scalar_from_pem(text: str) -> int:
    """The private scalar of a PEM EC private key."""
    blocks = pem_blocks(text)
    if not blocks:
        raise LogError("PEM_EMPTY")
    kind, der = blocks[0]
    if kind not in ("EC PRIVATE KEY", "PRIVATE KEY"):
        raise LogError("PEM_UNSUPPORTED_TYPE:" + kind)
    _, sequence, _ = der_read(der, 0)
    pos = 0
    _, version, pos = der_read(sequence, pos)
    if kind == "PRIVATE KEY":
        # PKCS 8: version, algorithm identifier, then the wrapped key.
        _, _, pos = der_read(sequence, pos)
        _, octets, _ = der_read(sequence, pos)
        _, inner, _ = der_read(octets, 0)
        _, scalar_bytes, _ = der_read(inner, 0)
        return int.from_bytes(scalar_bytes, "big")
    # SEC 1: version, private key octet string, then optional parameters.
    _, octets, _ = der_read(sequence, pos)
    return int.from_bytes(octets, "big")


# --- RFC 6962 ---------------------------------------------------------------

def hash_leaf(data: bytes) -> bytes:
    """The leaf hash of RFC 6962."""
    return hashlib.sha256(b"\x00" + data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """The node hash of RFC 6962."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def root_from_inclusion_proof(index: int, size: int, leaf_hash: bytes,
                              proof) -> bytes:
    """The tree root implied by an inclusion proof.

    The audit path is split in two. The inner part follows the leaf index:
    the sibling is on the left when the bit is clear and on the right when
    the bit is set. The border part consists of left siblings only. The split
    point is the height at which the path of the leaf and the path of the
    last leaf of the tree diverge.
    """
    if index >= size:
        raise LogError("INDEX_BEYOND_TREE_SIZE")
    if len(leaf_hash) != DIGEST_SIZE:
        raise LogError("LEAF_HASH_LENGTH")
    inner = int(index ^ (size - 1)).bit_length()
    border = bin(int(index) >> inner).count("1")
    if len(proof) != inner + border:
        raise LogError("PROOF_LENGTH")
    seed = leaf_hash
    for level, sibling in enumerate(proof[:inner]):
        if (index >> level) & 1:
            seed = hash_children(sibling, seed)
        else:
            seed = hash_children(seed, sibling)
    for sibling in proof[inner:]:
        seed = hash_children(sibling, seed)
    return seed


# --- Canonical JSON ---------------------------------------------------------

def jcs_canonicalize(obj) -> bytes:
    """The RFC 8785 canonical form of a JSON value.

    The bundle that a signed entry timestamp covers holds a string, an
    integer and two strings, so the canonical form is the compact form with
    the keys in order. A language default that keeps a space after the
    separator, or that escapes a non ASCII character, produces different
    bytes and a signature that does not verify.
    """
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def signed_entry_timestamp_bundle(entry: dict) -> dict:
    """The bundle a signed entry timestamp covers."""
    return {
        "body": entry["body"],
        "integratedTime": entry["integratedTime"],
        "logIndex": entry["logIndex"],
        "logID": entry["logID"],
    }


# --- Signed note and checkpoint ---------------------------------------------

def parse_signed_note(text: str):
    """Split a signed note into (note text, signature lines).

    A signature line carries the key hint in its first four decoded bytes,
    the key hint being the first four bytes of the SHA-256 digest of the
    signer public key.
    """
    marker = "\n\n"
    cut = text.rfind(marker)
    if cut < 0:
        raise LogError("NOTE_MALFORMED")
    note = text[:cut + 1]
    rest = text[cut + 2:]
    if not rest or not rest.endswith("\n"):
        raise LogError("NOTE_MALFORMED")
    signatures = []
    for line in rest.split("\n"):
        if not line:
            continue
        if not line.startswith("— "):
            raise LogError("NOTE_SIGNATURE_PREFIX")
        remainder = line[len("— "):]
        parts = remainder.split(" ")
        if len(parts) < 2 or not parts[0]:
            raise LogError("NOTE_SIGNATURE_LINE")
        raw = base64.b64decode(parts[1])
        if len(raw) < 5:
            raise LogError("NOTE_SIGNATURE_TOO_SHORT")
        signatures.append({
            "name": parts[0],
            "key_hint": int.from_bytes(raw[:4], "big"),
            "signature": raw[4:],
        })
    if not signatures:
        raise LogError("NOTE_WITHOUT_SIGNATURE")
    return note, signatures


def parse_checkpoint(text: str):
    """The origin, size and root hash of a signed checkpoint."""
    note, signatures = parse_signed_note(text)
    lines = note.split("\n")
    if len(lines) < 4:
        raise LogError("CHECKPOINT_MALFORMED")
    origin = lines[0]
    size_text = lines[1]
    root_b64 = lines[2]
    if not origin:
        raise LogError("CHECKPOINT_ORIGIN_EMPTY")
    if not size_text.isdigit():
        raise LogError("CHECKPOINT_SIZE_INVALID")
    try:
        root_hash = base64.b64decode(root_b64)
    except Exception as exc:  # noqa: BLE001 - reported as a log error
        raise LogError("CHECKPOINT_ROOT_INVALID:" + type(exc).__name__)
    return {
        "origin": origin,
        "size": int(size_text),
        "root_hash": root_hash,
        "note": note,
        "signatures": signatures,
    }


# --- Transport --------------------------------------------------------------

def http_get(url: str, timeout: int = 60):
    """Fetch a URL; return (status, body bytes)."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except Exception as exc:  # noqa: BLE001 - the caller reports the type
        return -1, ("%s: %s" % (type(exc).__name__, exc)).encode("utf-8", "replace")


def http_post(url: str, payload: bytes, content_type: str, timeout: int = 120):
    """Post a payload; return (status, body bytes)."""
    request = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": content_type})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except Exception as exc:  # noqa: BLE001 - the caller reports the type
        return -1, ("%s: %s" % (type(exc).__name__, exc)).encode("utf-8", "replace")
