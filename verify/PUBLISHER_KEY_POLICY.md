# Publisher key continuity policy

This policy describes how the keys of the publisher of OceanVerify are kept
continuous, and what a reader may and may not conclude from the registry.

It is a policy about keys and evidence. It says nothing about engineering
validity, physical safety, regulatory compliance, and it does not say that
the publisher is trustworthy.

## What is registered

`reports/release/publisher-key-registry.json` holds one record per key that
signed a publication of this project. Each record carries:

| Field | Meaning |
| --- | --- |
| `key_id` | The name of the key inside this registry. It is not a name outside it. |
| `algorithm` | The algorithm of the signature. |
| `public_key_kind` | `certificate` or `public-key`. |
| `certificate_file` | The file in this repository that holds the key. |
| `certificate_file_sha256` | The digest of that file. |
| `certificate_sha256` | The digest of the DER of the certificate. |
| `public_key_sha256` | The digest of the DER of the public key inside the certificate. |
| `subject_name_in_certificate` | A name that the holder of the key wrote into the certificate. |
| `subject_name_is_authenticated` | Always `false` for a self signed certificate. |
| `status` | `ACTIVE`, `RETIRED` or `REVOKED`. |
| `first_published_at`, `last_observed_at` | When the key was first published and when it was last seen. |
| `rotated_from`, `rotated_to` | The fingerprints of the neighbouring keys in a rotation. |
| `handover_statements` | The statements in which the old key names the new key. |
| `revoked_at`, `revocation_reason` | When a key was revoked and why. |
| `channels` | The channels on which the fingerprint of the key was published. |

## The identity of the publisher is not judged

The name inside the certificate is written by the holder of the key. It is
not an organisation identity that anybody has confirmed, and the registry
says so in `subject_name_is_authenticated` and in
`publisher.identity_status`.

The fields `publisher_trust`, `trust_verification_status` and
`engineering_validity` stay `NOT_JUDGED` in every report that this project
produces. A verification says that bytes agree with bytes. It does not say
that the party that made the bytes is who it says it is.

The self signed certificate stays in place as the first stage of the
verification. Replacing it with an identity that a certificate authority has
confirmed is a later step, and it is not needed for the verification to hold.

## The fingerprint is published on more than one channel

The fingerprint of a key has to be published on at least
`fingerprint_channels_required` channels, and at least
`independent_trust_domains_required` of those channels have to belong to a
management domain other than the domain of the publisher.

A channel carries the name of the operator that runs it and the management
domain it belongs to. Two channels of the same operator are one source, not
two, and they do not satisfy the second requirement.

For the key that is registered today the channels are:

| Channel | Operator | Management domain |
| --- | --- | --- |
| The version control system of this repository | SINOSHOP-OPEN | publisher |
| The entry of the transparency log | sigstore | third-party |
| The registry of an independent reproducer | not yet registered | third-party |

The third channel is empty. It is filled in by a party outside this project,
and the publisher does not write into it and cannot remove what is written
there.

## Rotation

A new key does not become the publisher because it says so.

1. The old key signs a statement that names the new key by its fingerprint.
2. The statement is published on the same channels as the fingerprints.
3. The record of the old key gains the statement and names the new key in
   `rotated_to`.
4. The record of the new key names the old key in `rotated_from` and holds
   the same statement.
5. The record of the old key becomes `RETIRED`. It is never deleted.

A key that appears without a handover statement is a separate key. It may
sign a publication, and that publication is verified with that key, but the
publications that the earlier key signed keep the earlier key.

## Revocation

A key that is believed to be compromised is marked `REVOKED`, with the time
and the reason.

A revocation is not a retraction. The publications that the key signed before
the revocation keep verifying, because the signature was made while the key
was still in use. What the revocation says is that the key may not sign
anything new.

A key that was used after its revocation is a finding, and the publication it
signed is reported as `MISMATCH`.

## What the reader may conclude

From the registry and the publications a reader may conclude:

- which key signed which publication;
- that the same key was seen on the stated channels;
- that a key was rotated only with a handover statement, or that it was not;
- that a key was revoked, and when.

A reader may not conclude that the publisher is an authorised representative
of any organisation. That question is open, and the registry marks it as
open instead of closing it.
