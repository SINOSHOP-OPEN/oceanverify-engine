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

# NIST P-384 (secp384r1). A time stamp authority may hold a key of this
# curve even though the publisher of the anchor holds one of P-256, so the
# verifier knows both curves and does not assume one.
P384_FIELD_PRIME = (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1
P384_CURVE_B = int(
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112"
    "0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)
P384_BASE_X = int(
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98"
    "59f741e082542a385502f25dbf55296c3a545e3872760ab7", 16)
P384_BASE_Y = int(
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c"
    "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffff"
    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)

# The named curves a public key may name, with the object identifier of each.
_CURVES = {
    bytes.fromhex("2a8648ce3d030107"): {
        "name": "p256",
        "prime": FIELD_PRIME,
        "a": CURVE_A,
        "b": CURVE_B,
        "base": (BASE_X, BASE_Y),
        "order": ORDER,
        "size": 32,
    },
    bytes.fromhex("2b81040022"): {
        "name": "p384",
        "prime": P384_FIELD_PRIME,
        "a": P384_FIELD_PRIME - 3,
        "b": P384_CURVE_B,
        "base": (P384_BASE_X, P384_BASE_Y),
        "order": P384_ORDER,
        "size": 48,
    },
}

USER_AGENT = "oceanverify-anchor-publication-verifier"


class LogError(Exception):
    """A transparency log artefact cannot be read or does not verify."""


# --- Field arithmetic -------------------------------------------------------

def _inverse(value: int, modulus: int) -> int:
    return pow(value, -1, modulus)


def _curve_point_add(first, second, prime, a):
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2 and (y1 + y2) % prime == 0:
        return None
    if first == second:
        slope = (3 * x1 * x1 + a) * _inverse(2 * y1, prime) % prime
    else:
        slope = (y2 - y1) * _inverse(x2 - x1, prime) % prime
    x3 = (slope * slope - x1 - x2) % prime
    y3 = (slope * (x1 - x3) - y1) % prime
    return (x3, y3)


def _curve_point_multiply(scalar: int, point, prime, a):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _curve_point_add(result, addend, prime, a)
        addend = _curve_point_add(addend, addend, prime, a)
        scalar >>= 1
    return result


def _curve_on_curve(point, prime, a, b) -> bool:
    if point is None:
        return False
    x, y = point
    if not (0 <= x < prime and 0 <= y < prime):
        return False
    left = (y * y) % prime
    right = (x * x * x + a * x + b) % prime
    return left == right


def _point_add(first, second):
    return _curve_point_add(first, second, FIELD_PRIME, CURVE_A)


def _point_multiply(scalar: int, point):
    return _curve_point_multiply(scalar, point, FIELD_PRIME, CURVE_A)


def _on_curve(point) -> bool:
    return _curve_on_curve(point, FIELD_PRIME, CURVE_A, CURVE_B)


def ec_public_point_from_spki(spki_der: bytes):
    """The public point and the curve of a DER SubjectPublicKeyInfo.

    The curve is read from the name the key carries, not from the length of
    the point, so that a key of a curve this verifier does not know is
    reported as unsupported instead of being read as another curve.
    """
    _, content, _ = der_read(spki_der, 0)
    pos = 0
    tag, algorithm, pos = der_read(content, pos)
    if tag != 0x30:
        raise LogError("PUBLIC_KEY_ALGORITHM_MALFORMED")
    tag, oid, inner = der_read(algorithm, 0)
    if tag != 0x06 or oid != bytes.fromhex("2a8648ce3d0201"):
        raise LogError("PUBLIC_KEY_NOT_AN_EC_KEY")
    tag, named, _ = der_read(algorithm, inner)
    if tag != 0x06:
        raise LogError("PUBLIC_KEY_WITHOUT_A_NAMED_CURVE")
    curve = _CURVES.get(named)
    if curve is None:
        raise LogError("PUBLIC_KEY_CURVE_UNSUPPORTED")
    tag, bits, _ = der_read(content, pos)
    if tag != 0x03 or not bits or bits[0] != 0x00:
        raise LogError("PUBLIC_KEY_NOT_A_BIT_STRING")
    body = bits[1:]
    if not body or body[0] != 0x04:
        raise LogError("PUBLIC_KEY_NOT_UNCOMPRESSED")
    if len(body) != 1 + 2 * curve["size"]:
        raise LogError("PUBLIC_KEY_LENGTH")
    point = (int.from_bytes(body[1:1 + curve["size"]], "big"),
             int.from_bytes(body[1 + curve["size"]:], "big"))
    if not _curve_on_curve(point, curve["prime"], curve["a"], curve["b"]):
        raise LogError("PUBLIC_KEY_NOT_ON_THE_CURVE")
    return point, curve


def ecdsa_verify_digest(digest: bytes, signature: bytes, point, curve) -> bool:
    """Check an ECDSA signature over a digest on the curve it names.

    The digest is cut on the left to the length of the order of the curve,
    because that is what the standard says when the digest is longer than the
    order of the group.
    """
    try:
        r, s = der_signature_integers(signature)
    except LogError:
        return False
    order = curve["order"]
    if not (1 <= r < order and 1 <= s < order):
        return False
    if not _curve_on_curve(point, curve["prime"], curve["a"], curve["b"]):
        return False
    value = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - order.bit_length()
    if excess > 0:
        value >>= excess
    weight = _inverse(s, order)
    left = _curve_point_multiply((value * weight) % order, curve["base"],
                                 curve["prime"], curve["a"])
    right = _curve_point_multiply((r * weight) % order, point,
                                  curve["prime"], curve["a"])
    total = _curve_point_add(left, right, curve["prime"], curve["a"])
    if total is None:
        return False
    return total[0] % order == r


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


def pem_text(der: bytes, kind: str = "CERTIFICATE") -> str:
    """The PEM text of DER bytes."""
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index:index + 64] for index in range(0, len(body), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (kind, "\n".join(lines), kind)


def der_element(tag: int, content: bytes) -> bytes:
    """Rebuild a complete DER element from a tag and its content."""
    if len(content) > 127:
        raise LogError("DER_ELEMENT_TOO_LONG")
    return bytes([tag, len(content)]) + content


def der_element_long(tag: int, content: bytes) -> bytes:
    """Rebuild a complete DER element, also for a long content."""
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    out = b""
    count = len(content)
    while count:
        out = bytes([count & 0xFF]) + out
        count >>= 8
    return bytes([tag, 0x80 | len(out)]) + out + content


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


def certificate_spki(der: bytes) -> bytes:
    """The DER SubjectPublicKeyInfo of a DER X.509 certificate.

    The public key of a certificate is read without assuming that it is an
    elliptic curve key, because a time stamp authority may hold an RSA key.
    """
    _, certificate, _ = der_read(der, 0)
    pos = 0
    _, body, pos = der_read(certificate, pos)
    inner = 0
    tag, _, inner = der_read(body, inner)
    if tag != 0xA0:
        inner -= 1
    for _ in range(5):                    # serial, algorithm, issuer, validity, subject
        _, _, inner = der_read(body, inner)
    tag, content, _ = der_read(body, inner)
    if tag != 0x30:
        raise LogError("CERTIFICATE_PUBLIC_KEY_NOT_A_SEQUENCE")
    return der_element_long(0x30, content)


def certificate_serial(der: bytes) -> bytes:
    """The serial number bytes of a DER X.509 certificate."""
    _, certificate, _ = der_read(der, 0)
    pos = 0
    _, body, pos = der_read(certificate, pos)
    inner = 0
    tag, _, inner = der_read(body, inner)
    if tag != 0xA0:
        inner -= 1
    _, serial, _ = der_read(body, inner)
    return serial


def certificate_issuer(der: bytes) -> bytes:
    """The DER encoded issuer name of a DER X.509 certificate."""
    _, certificate, _ = der_read(der, 0)
    pos = 0
    _, body, pos = der_read(certificate, pos)
    inner = 0
    tag, _, inner = der_read(body, inner)
    if tag != 0xA0:
        inner -= 1
    for _ in range(2):                    # serial, algorithm
        _, _, inner = der_read(body, inner)
    _, issuer, _ = der_read(body, inner)
    return issuer


def certificate_subject_key_identifier(der: bytes):
    """The subject key identifier of a certificate, when it carries one."""
    try:
        _, certificate, _ = der_read(der, 0)
        pos = 0
        _, body, pos = der_read(certificate, pos)
        inner = 0
        tag, _, inner = der_read(body, inner)
        if tag != 0xA0:
            inner -= 1
        for _ in range(5):                # serial, algorithm, issuer, validity, subject
            _, _, inner = der_read(body, inner)
        _, spki, _ = der_read(body, inner)
        _, spki_body, _ = der_read(spki, 0)
        inner = 0
        _, _, inner = der_read(spki_body, inner)     # algorithm
        _, _, inner = der_read(spki_body, inner)     # public key
        # The optional fields of a certificate follow the public key.
        while inner < len(spki_body):
            tag, extension, inner = der_read(spki_body, inner)
            if tag != 0xA3:
                continue
            _, sequence, _ = der_read(extension, 0)
            ext_pos = 0
            while ext_pos < len(sequence):
                _, item, ext_pos = der_read(sequence, ext_pos)
                item_pos = 0
                _, oid, item_pos = der_read(item, item_pos)
                if oid != _SUBJECT_KEY_IDENTIFIER_OID:
                    continue
                tag, value, _ = der_read(item, item_pos)
                if tag == 0x04:
                    return value
    except LogError:
        return None
    return None


def certificate_tbs(der: bytes) -> bytes:
    """The DER bytes of the signed part of a DER X.509 certificate."""
    _, certificate, _ = der_read(der, 0)
    tag, content, _ = der_read(certificate, 0)
    if tag != 0x30:
        raise LogError("CERTIFICATE_NOT_A_SEQUENCE")
    return der_element_long(0x30, content)


def certificate_signature(der: bytes):
    """The (algorithm oid, signature bytes) of a DER X.509 certificate."""
    _, certificate, _ = der_read(der, 0)
    pos = 0
    _, _, pos = der_read(certificate, pos)
    tag, algorithm, pos = der_read(certificate, pos)
    if tag != 0x30:
        raise LogError("CERTIFICATE_SIGNATURE_ALGORITHM_MALFORMED")
    tag, signature, pos = der_read(certificate, pos)
    if tag != 0x03 or not signature or signature[0] != 0x00:
        raise LogError("CERTIFICATE_SIGNATURE_MALFORMED")
    return _algorithm_oid(algorithm), signature[1:]


def verify_certificate_signature(leaf: bytes, issuer: bytes):
    """Check that a certificate is signed by the key of the issuer certificate.

    A certificate states a name and a serial number, and anybody can write
    both into a certificate of their own. The signature of the issuer over the
    signed part of the certificate is what makes the name and the serial
    number mean something, so it is checked and not assumed.
    """
    try:
        algorithm_oid, signature = certificate_signature(leaf)
        tbs = certificate_tbs(leaf)
        spki = certificate_spki(issuer)
    except LogError as error:
        return False, str(error)
    family = _RSA_BY_OID.get(bytes.fromhex(algorithm_oid))
    if family is not None:
        digest_name = family[1]
        digest = hashlib.new(digest_name, tbs).digest()
        try:
            modulus, exponent = rsa_public_key_from_spki(spki)
        except LogError as error:
            return False, str(error)
        if rsa_verify_pkcs1v15(digest, signature, modulus, exponent, digest_name):
            return True, "CERTIFICATE_SIGNATURE_VALID"
        return False, "CERTIFICATE_SIGNATURE_INVALID"
    family = _ECDSA_BY_OID.get(bytes.fromhex(algorithm_oid))
    if family is not None:
        digest_name = family[1]
        digest = hashlib.new(digest_name, tbs).digest()
        try:
            point, curve = ec_public_point_from_spki(spki)
        except LogError as error:
            return False, str(error)
        if ecdsa_verify_digest(digest, signature, point, curve):
            return True, "CERTIFICATE_SIGNATURE_VALID"
        return False, "CERTIFICATE_SIGNATURE_INVALID"
    return False, "CERTIFICATE_SIGNATURE_ALGORITHM_UNSUPPORTED"


def rsa_public_key_from_spki(spki_der: bytes):
    """The (modulus, exponent) of a DER RSA SubjectPublicKeyInfo."""
    _, content, _ = der_read(spki_der, 0)
    pos = 0
    _, _, pos = der_read(content, pos)                # algorithm identifier
    tag, bits, _ = der_read(content, pos)             # subject public key
    if tag != 0x03 or not bits or bits[0] != 0x00:
        raise LogError("PUBLIC_KEY_NOT_A_BIT_STRING")
    _, key, _ = der_read(bits[1:], 0)
    pos = 0
    tag, modulus, pos = der_read(key, pos)
    if tag != 0x02:
        raise LogError("RSA_MODULUS_NOT_AN_INTEGER")
    tag, exponent, pos = der_read(key, pos)
    if tag != 0x02:
        raise LogError("RSA_EXPONENT_NOT_AN_INTEGER")
    modulus_value = int.from_bytes(modulus, "big")
    exponent_value = int.from_bytes(exponent, "big")
    if modulus_value <= 0 or exponent_value <= 0:
        raise LogError("RSA_KEY_OUT_OF_RANGE")
    return modulus_value, exponent_value


def rsa_verify_pkcs1v15(digest: bytes, signature: bytes, modulus: int,
                        exponent: int, digest_name: str) -> bool:
    """Check an RSA PKCS#1 v1.5 signature over a digest.

    The scheme is the one every certificate authority uses: the digest is
    placed in a fixed structure, the block is padded with ones and the block is
    raised to the public exponent. The comparison is exact, so a signature
    over different bytes does not pass.
    """
    prefix = _DIGEST_INFO_PREFIX.get(digest_name)
    if prefix is None:
        return False
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    block = pow(value, exponent, modulus).to_bytes(size, "big")
    padding = size - 3 - len(prefix) - len(digest)
    if padding < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + prefix + digest
    return block == expected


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
    return ecdsa_verify_digest(digest, signature, point, _CURVES[
        bytes.fromhex("2a8648ce3d030107")])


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

    The lines of a note may end with a carriage return and a line feed when
    the note travels through a transport that rewrites the line endings. The
    note is read with the line endings normalised, and the bytes as they
    arrived are kept by the caller, so that a signature over either form can
    be checked.
    """
    normalized = text.replace("\r\n", "\n")
    marker = "\n\n"
    cut = normalized.rfind(marker)
    if cut < 0:
        raise LogError("NOTE_MALFORMED")
    note = normalized[:cut + 1]
    rest = normalized[cut + 2:]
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


def _raw_note(text: str) -> str:
    """The note as it arrived, without the signatures."""
    for marker in ("\r\n\r\n", "\n\n"):
        cut = text.rfind(marker)
        if cut >= 0:
            return text[:cut + len(marker) - 2]
    return ""


def signed_note_bytes(text: str):
    """The bytes that the signature of a signed note covers.

    A transparency log writes a note with one line feed after every line and
    signs exactly those bytes. A transport may rewrite the line endings of the
    note on its way, so the note is normalised once before it is checked, and
    the form is decided by the note itself:

    - a note whose lines all end with a line feed is taken as it is;
    - a note whose lines all end with a carriage return and a line feed is
      taken in the form of the log, with the carriage returns removed;
    - a note that mixes the two forms, and a note that holds a carriage
      return that does not end a line, are refused.

    The note is not tried in two forms. A note that is tried in two forms
    verifies in a form that nobody signed, and the difference between the two
    forms is exactly the difference that a rewrite of the line endings makes.

    Return (bytes, error code). The error code is empty when the bytes were
    determined.
    """
    if "\r" in text.replace("\r\n", ""):
        return None, "CHECKPOINT_LINE_ENDINGS_AMBIGUOUS"
    crlf = text.count("\r\n")
    bare_lf = text.count("\n") - crlf
    if crlf and bare_lf:
        return None, "CHECKPOINT_LINE_ENDINGS_MIXED"
    normalized = text.replace("\r\n", "\n")
    cut = normalized.rfind("\n\n")
    if cut < 0:
        return None, "CHECKPOINT_MALFORMED"
    return normalized[:cut + 1].encode("utf-8"), ""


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
    tree_id = None
    origin_name = origin
    if " - " in origin:
        head, _, tail = origin.rpartition(" - ")
        if tail.isdigit():
            origin_name = head
            tree_id = int(tail)
    return {
        "origin": origin,
        "origin_name": origin_name,
        "tree_id": tree_id,
        "size": int(size_text),
        "root_hash": root_hash,
        "note": note,
        "note_raw": _raw_note(text),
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


# --- RFC 6962 consistency proof ---------------------------------------------
#
# A consistency proof says that the tree of size m is a prefix of the tree of
# size n. It is the piece of evidence that separates "the log appended" from
# "the log was rewritten", so it is checked and not assumed.
#
# The algorithm follows the reference implementation of the merkle library that
# the log server itself uses: the proof is a seed, then an inner part that
# follows the bits of the leaf index, then a border part of left siblings.
# The old root is rebuilt from the left hand side of every level, the new root
# from both sides.

def _decomp_inclusion_proof(index: int, size: int):
    """The inner and border lengths of an inclusion proof."""
    inner = (index ^ (size - 1)).bit_length()
    border = bin(index >> inner).count("1")
    return inner, border


def _trailing_zeros(value: int) -> int:
    if value == 0:
        return 64
    return (value & -value).bit_length() - 1


def _chain_inner(seed: bytes, proof, index: int) -> bytes:
    for level, sibling in enumerate(proof):
        if (index >> level) & 1:
            seed = hash_children(sibling, seed)
        else:
            seed = hash_children(seed, sibling)
    return seed


def _chain_inner_right(seed: bytes, proof, index: int) -> bytes:
    for level, sibling in enumerate(proof):
        if (index >> level) & 1:
            seed = hash_children(sibling, seed)
    return seed


def _chain_border_right(seed: bytes, proof) -> bytes:
    for sibling in proof:
        seed = hash_children(sibling, seed)
    return seed


def root_from_consistency_proof(size1: int, size2: int, proof, root1: bytes) -> bytes:
    """The root of the tree of size2 that the consistency proof implies.

    The proof is taken as it is returned by the log: the seed of the right
    hand perfect subtree of the old tree, then the inner part, then the border
    part. The old root is rebuilt as well and has to match, otherwise the
    proof is not about this tree at all.
    """
    if size2 < size1:
        raise LogError("CONSISTENCY_SIZES_INVERTED")
    if size1 == size2:
        if proof:
            raise LogError("CONSISTENCY_PROOF_NOT_EMPTY")
        return root1
    if size1 == 0:
        raise LogError("CONSISTENCY_PROOF_FROM_EMPTY_TREE")
    if not proof:
        raise LogError("CONSISTENCY_PROOF_EMPTY")
    inner, border = _decomp_inclusion_proof(size1 - 1, size2)
    shift = _trailing_zeros(size1)
    inner -= shift
    seed, start = proof[0], 1
    if size1 == (1 << shift):
        seed, start = root1, 0
    if len(proof) != start + inner + border:
        raise LogError("CONSISTENCY_PROOF_LENGTH")
    body = proof[start:]
    mask = (size1 - 1) >> shift
    old_root = _chain_border_right(
        _chain_inner_right(seed, body[:inner], mask), body[inner:])
    if old_root != root1:
        raise LogError("CONSISTENCY_OLD_ROOT_MISMATCH")
    return _chain_border_right(
        _chain_inner(seed, body[:inner], mask), body[inner:])


def verify_consistency(size1: int, size2: int, proof, root1: bytes, root2: bytes):
    """Check a consistency proof; return (holds, reason)."""
    try:
        computed = root_from_consistency_proof(size1, size2, proof, root1)
    except LogError as error:
        return False, str(error)
    if computed != root2:
        return False, "CONSISTENCY_NEW_ROOT_MISMATCH"
    return True, "CONSISTENCY_PROOF_VALID"


def fetch_consistency_proof(log_base: str, first_size: int, last_size: int):
    """Ask the log for a consistency proof; return (status, hashes)."""
    url = "%s/api/v1/log/proof?firstSize=%d&lastSize=%d" % (
        log_base.rstrip("/"), first_size, last_size)
    status, body = http_get(url)
    if status != 200:
        return status, []
    try:
        parsed = json.loads(body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - the caller reports it
        return status, []
    hashes = parsed.get("hashes") if isinstance(parsed, dict) else None
    if not isinstance(hashes, list):
        return status, []
    return status, hashes


# --- RFC 3161 time stamp ----------------------------------------------------
#
# A time stamp from an authority outside the publisher and outside the log is
# a witness of time that neither of them can move. The token is a CMS
# SignedData; what matters here is the imprint, the generation time and the
# signature of the authority that is named in the token.

_SHA256_OID = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
_SHA384_OID = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02])
_SHA512_OID = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03])
_SHA1_OID = bytes([0x2B, 0x0E, 0x03, 0x02, 0x1A])

# The algorithms a signer of a time stamp may name. A digest algorithm and a
# signature algorithm that do not belong to the same pair are not read with a
# guess; the token is refused.
_DIGEST_BY_OID = {
    _SHA1_OID: "sha1",
    _SHA256_OID: "sha256",
    _SHA384_OID: "sha384",
    _SHA512_OID: "sha512",
}

# The prefix of the DER DigestInfo of each digest, as PKCS#1 v1.5 wants it.
_DIGEST_INFO_PREFIX = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

_RSA_BY_OID = {
    bytes.fromhex("2a864886f70d010105"): ("rsa", "sha1"),
    bytes.fromhex("2a864886f70d01010b"): ("rsa", "sha256"),
    bytes.fromhex("2a864886f70d01010c"): ("rsa", "sha384"),
    bytes.fromhex("2a864886f70d01010d"): ("rsa", "sha512"),
}

_ECDSA_BY_OID = {
    bytes.fromhex("2a8648ce3d040301"): ("ecdsa", "sha1"),
    bytes.fromhex("2a8648ce3d040302"): ("ecdsa", "sha256"),
    bytes.fromhex("2a8648ce3d040303"): ("ecdsa", "sha384"),
    bytes.fromhex("2a8648ce3d040304"): ("ecdsa", "sha512"),
}

_MESSAGE_DIGEST_OID = bytes.fromhex("2a864886f70d010904")
_SUBJECT_KEY_IDENTIFIER_OID = bytes.fromhex("551d0e")
_ISSUER_AND_SERIAL_OID = bytes.fromhex("2a864886f70d010901")


def _der_wrap(tag: int, payload: bytes) -> bytes:
    if len(payload) < 128:
        return bytes([tag, len(payload)]) + payload
    out = b""
    count = len(payload)
    while count:
        out = bytes([count & 0xFF]) + out
        count >>= 8
    return bytes([tag, 0x80 | len(out)]) + out + payload


def timestamp_request(digest: bytes) -> bytes:
    """A DER TimeStampReq for a SHA-256 imprint."""
    algorithm = _der_wrap(0x30, _der_wrap(0x06, _SHA256_OID) + _der_wrap(0x05, b""))
    imprint = _der_wrap(0x30, algorithm + _der_wrap(0x04, digest))
    return _der_wrap(0x30, _der_wrap(0x02, b"\x01") + imprint)


def parse_timestamp_token(token: bytes) -> dict:
    """Read a DER TimeStampResp; return the parts that matter."""
    _, response, _ = der_read(token, 0)
    pos = 0
    tag, status_info, pos = der_read(response, pos)
    if tag != 0x30:
        raise LogError("TIMESTAMP_STATUS_MALFORMED")
    tag, status_value, _ = der_read(status_info, 0)
    if tag != 0x02 or int.from_bytes(status_value, "big") != 0:
        raise LogError("TIMESTAMP_STATUS_NOT_GRANTED")
    if pos >= len(response):
        raise LogError("TIMESTAMP_TOKEN_MISSING")
    tag, content_info, _ = der_read(response, pos)
    if tag != 0x30:
        raise LogError("TIMESTAMP_NOT_A_CONTENT_INFO")
    inner = 0
    _, _, inner = der_read(content_info, inner)          # content type
    tag, wrapper, inner = der_read(content_info, inner)
    if tag != 0xA0:
        raise LogError("TIMESTAMP_CONTENT_MISSING")
    _, signed_data, _ = der_read(wrapper, 0)
    fields = {}
    fields["signer_certificate_der"] = None
    fields["signed_attributes_der"] = None
    fields["signature"] = None
    fields["imprint"] = None
    fields["generated_at"] = None
    fields["policy"] = None
    pos = 0
    _, _, pos = der_read(signed_data, pos)              # version
    _, _, pos = der_read(signed_data, pos)              # digest algorithms
    _, encapsulated, pos = der_read(signed_data, pos)   # encapsulated content
    inner = 0
    _, _, inner = der_read(encapsulated, inner)          # content type
    tag, content, inner = der_read(encapsulated, inner)
    if tag != 0xA0:
        raise LogError("TIMESTAMP_CONTENT_NOT_WRAPPED")
    _, octets, _ = der_read(content, 0)
    fields["tst_info_der"] = octets
    if pos < len(signed_data):
        tag, content, nxt = der_read(signed_data, pos)
        if tag == 0xA0:
            # The certificates of the token, when it carries them.
            pos = nxt
            cert_pos = 0
            while cert_pos < len(content):
                cert_tag, certificate, cert_pos = der_read(content, cert_pos)
                if cert_tag == 0x30:
                    fields["signer_certificate_der"] = der_element_long(0x30, certificate)
                    break
    _, signer_infos, _ = der_read(signed_data, pos)
    info_pos = 0
    _, info, _ = der_read(signer_infos, info_pos)
    inner = 0
    _, _, inner = der_read(info, inner)                  # version
    tag, sid, inner = der_read(info, inner)
    if tag not in (0xA0, 0xA1, 0x30):
        raise LogError("TIMESTAMP_SIGNER_IDENTIFIER_UNREADABLE")
    fields["signer_identifier_tag"] = tag
    fields["signer_identifier_der"] = der_element_long(tag, sid)
    tag, digest_algorithm, inner = der_read(info, inner)
    if tag != 0x30:
        raise LogError("TIMESTAMP_DIGEST_ALGORITHM_MALFORMED")
    fields["digest_algorithm_oid"] = _algorithm_oid(digest_algorithm)
    tag, signed_attributes, inner = der_read(info, inner)
    if tag == 0xA0:
        fields["signed_attributes_der"] = der_element_long(0x31, signed_attributes)
        fields["message_digest"] = _message_digest_of(signed_attributes)
    tag, signature_algorithm, inner = der_read(info, inner)
    if tag != 0x30:
        raise LogError("TIMESTAMP_SIGNATURE_ALGORITHM_MALFORMED")
    fields["signature_algorithm_oid"] = _algorithm_oid(signature_algorithm)
    tag, signature, inner = der_read(info, inner)
    if tag != 0x04:
        raise LogError("TIMESTAMP_SIGNATURE_MISSING")
    fields["signature"] = signature
    tst = _parse_tst_info(octets)
    fields.update(tst)
    return fields


def _algorithm_oid(content: bytes) -> str:
    """The object identifier of an AlgorithmIdentifier."""
    tag, oid, _ = der_read(content, 0)
    if tag != 0x06:
        raise LogError("ALGORITHM_IDENTIFIER_WITHOUT_AN_OID")
    return oid.hex()


def _message_digest_of(content: bytes):
    """The message digest attribute of a set of signed attributes."""
    pos = 0
    while pos < len(content):
        tag, attribute, pos = der_read(content, pos)
        if tag != 0x30:
            continue
        item_pos = 0
        tag, oid, item_pos = der_read(attribute, item_pos)
        if tag != 0x06 or oid != _MESSAGE_DIGEST_OID:
            continue
        tag, values, _ = der_read(attribute, item_pos)
        if tag != 0x31:
            continue
        tag, value, _ = der_read(values, 0)
        if tag == 0x04:
            return value.hex()
    return None


def _parse_tst_info(der: bytes) -> dict:
    _, info, _ = der_read(der, 0)
    pos = 0
    _, _, pos = der_read(info, pos)                      # version
    tag, policy, pos = der_read(info, pos)
    if tag != 0x06:
        raise LogError("TIMESTAMP_POLICY_MISSING")
    _, imprint, pos = der_read(info, pos)
    _, _, pos = der_read(info, pos)                      # serial number
    tag, generated, pos = der_read(info, pos)
    if tag != 0x18:
        raise LogError("TIMESTAMP_GENERATION_TIME_MISSING")
    inner = 0
    _, algorithm, inner = der_read(imprint, inner)
    _, hash_value, _ = der_read(imprint, inner)
    return {
        "policy": policy.hex(),
        "imprint": hash_value.hex(),
        "imprint_algorithm": algorithm.hex(),
        "generated_at": generated.decode("ascii", "replace"),
    }


def verify_timestamp_token(token: bytes, digest: bytes, certificate_der=None,
                           issuer_der=None):
    """Check a time stamp token against a digest; return (holds, reason).

    The certificate of the signer is taken from the token when the token
    carries it, and from the caller when the reader holds the certificate the
    token is to be checked against. A token that carries no certificate cannot
    be checked offline unless the reader holds that certificate, and a token
    whose signer identifier does not name the certificate is refused.

    When the certificate of the authority is given, the certificate of the
    authority is checked against the certificate of the issuer that signed it.
    A name and a serial number can be written into a certificate by anybody,
    so the signature of the issuer over the certificate is what is checked.
    """
    try:
        fields = parse_timestamp_token(token)
    except LogError as error:
        return False, str(error)
    if fields.get("imprint") != digest.hex():
        return False, "TIMESTAMP_IMPRINT_MISMATCH"
    certificate = certificate_der or fields.get("signer_certificate_der")
    if not certificate:
        return False, "TIMESTAMP_CERTIFICATE_MISSING"
    attributes = fields.get("signed_attributes_der")
    signature = fields.get("signature")
    if not attributes or not signature:
        return False, "TIMESTAMP_SIGNATURE_MISSING"
    try:
        holds, reason = _verify_cms_signature(certificate, attributes, signature, fields)
    except LogError as error:
        return False, str(error)
    if not holds:
        return False, reason
    if issuer_der is None:
        return True, "TIMESTAMP_PROOF_VALID_CERTIFICATE_CHAIN_UNCHECKED"
    chained, chain_reason = verify_certificate_signature(certificate, issuer_der)
    if not chained:
        return False, chain_reason
    return True, "TIMESTAMP_PROOF_VALID"


def _verify_cms_signature(certificate: bytes, attributes: bytes, signature: bytes,
                           fields: dict):
    """Check the signature of a signer over the signed attributes of a token."""
    digest_name = _DIGEST_BY_OID.get(
        bytes.fromhex(fields.get("digest_algorithm_oid") or ""))
    if digest_name is None:
        raise LogError("TIMESTAMP_DIGEST_ALGORITHM_UNSUPPORTED")
    signature_oid = bytes.fromhex(fields.get("signature_algorithm_oid") or "")
    family = _RSA_BY_OID.get(signature_oid) or _ECDSA_BY_OID.get(signature_oid)
    if family is None:
        raise LogError("TIMESTAMP_SIGNATURE_ALGORITHM_UNSUPPORTED")
    if family[1] != digest_name:
        raise LogError("TIMESTAMP_ALGORITHM_PAIR_DOES_NOT_AGREE")
    declared = fields.get("message_digest")
    if declared is None:
        raise LogError("TIMESTAMP_MESSAGE_DIGEST_ATTRIBUTE_MISSING")
    expected = hashlib.new(digest_name, fields.get("tst_info_der") or b"").hexdigest()
    if declared != expected:
        return False, "TIMESTAMP_MESSAGE_DIGEST_MISMATCH"
    matched, reason = _signer_matches_certificate(certificate, fields)
    if not matched:
        return False, reason
    digest = hashlib.new(digest_name, attributes).digest()
    spki = certificate_spki(certificate)
    if family[0] == "rsa":
        modulus, exponent = rsa_public_key_from_spki(spki)
        if not rsa_verify_pkcs1v15(digest, signature, modulus, exponent, digest_name):
            return False, "TIMESTAMP_SIGNATURE_INVALID"
    else:
        point, curve = ec_public_point_from_spki(spki)
        if not ecdsa_verify_digest(digest, signature, point, curve):
            return False, "TIMESTAMP_SIGNATURE_INVALID"
    return True, "TIMESTAMP_PROOF_VALID"


def _signer_matches_certificate(certificate: bytes, fields: dict):
    """Check that the certificate is the one the token names as its signer."""
    identifier = fields.get("signer_identifier_der")
    if not identifier:
        return False, "TIMESTAMP_SIGNER_IDENTIFIER_MISSING"
    tag = fields.get("signer_identifier_tag")
    _, content, _ = der_read(identifier, 0)
    if tag == 0xA0:
        value = certificate_subject_key_identifier(certificate)
        if value is None:
            return False, "TIMESTAMP_SIGNER_IDENTIFIER_UNCHECKABLE"
        if value != content:
            return False, "TIMESTAMP_SIGNER_DOES_NOT_MATCH_THE_CERTIFICATE"
        return True, ""
    pos = 0
    tag, issuer, pos = der_read(content, 0)
    if tag != 0x30:
        return False, "TIMESTAMP_SIGNER_IDENTIFIER_UNREADABLE"
    tag, serial, _ = der_read(content, pos)
    if tag != 0x02:
        return False, "TIMESTAMP_SIGNER_IDENTIFIER_UNREADABLE"
    if issuer != certificate_issuer(certificate):
        return False, "TIMESTAMP_SIGNER_DOES_NOT_MATCH_THE_CERTIFICATE"
    if serial.lstrip(b"\x00") != certificate_serial(certificate).lstrip(b"\x00"):
        return False, "TIMESTAMP_SIGNER_DOES_NOT_MATCH_THE_CERTIFICATE"
    return True, ""
