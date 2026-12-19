# Signature Envelope Contract (OVE-17, V1.2.5)

This document defines a generic, pluggable signature envelope. No private key,
shared secret or credential is stored in this repository. Keys are supplied at
runtime by the caller or a protected environment.

## Envelope fields

| Field | Meaning |
|---|---|
| `envelope_version` | format version, currently `1.0` |
| `scheme` | scheme name, e.g. `HMAC-SHA256` |
| `scheme_kind` | `SYMMETRIC_MAC` or `ASYMMETRIC_SIGNATURE` |
| `signer_identity` | public identity label |
| `key_id` | key identifier referenced by the trust policy |
| `payload_type` | media type of the signed payload |
| `payload_digest` | SHA-256 hex digest of the payload bytes |
| `signature` | base64 signature bytes |

The signature is computed over the canonical JSON bytes of the envelope in
which `signature` is empty; all other fields are included in the signed body.
Unknown or missing fields are rejected. `HMAC-SHA256` is defined as
`SYMMETRIC_MAC`; an envelope that labels it `ASYMMETRIC_SIGNATURE` is rejected.

## Providers

Python's standard library provides SHA-256 and HMAC but no public-key signature
primitive. The engine therefore accepts a provider object implementing
`scheme`, `kind`, `sign(payload, key_id)` and
`verify(payload, signature, key, key_id)`. Built in is `HmacSha256Provider`,
typed `SYMMETRIC_MAC`. An asymmetric provider may be registered at runtime. If
no provider exists for a declared scheme, verification returns `BLOCKED` with
reason `PROVIDER_UNAVAILABLE`; a hash or MAC is never substituted for an
asymmetric signature.

## Verification

`verify_signature(envelope, public_key, payload=..., trust_policy=...)` returns
a structured result with `status` in `VALID`, `INVALID`, `REJECTED`, `BLOCKED`
and a `reason`. When a payload is supplied its digest is compared first. When a
trust policy is supplied it is validated and the identity, revocation state,
scheme allowance, asymmetric requirement and key id are checked. Trust policies
list allowed schemes, trusted identities with optional key id and revocation
flag, plus explicit revoked identity and key lists. An unknown identity is
treated as not trusted.

`is_digital_signature` is true only for `ASYMMETRIC_SIGNATURE`. A valid
`SYMMETRIC_MAC` result is shared-key authentication: it proves possession of the
shared key and provides no public verifiability or non-repudiation.

A valid envelope proves integrity of the signed bytes and possession of the
applicable key. It does not prove the truth of the payload, physical validity,
structural safety or regulatory compliance, and it is not an engineering
acceptance certificate.
