# Public publication of an external anchor (OVC-10)

This guide is for a verifier who holds **no internal credential**, **no internal
environment** and **no internal report**. Everything below runs with a stock
Python 3.9+ interpreter and the standard library only. No package install, no
account, no token, no access to anything that was not published.

## What this proves, and what it does not

A successful check states one thing: the anchor bytes you obtained, the entry
of the public transparency log, the publisher signature and the signatures of
the log all agree with each other, and the log holds a signed statement of when
the publication happened. It does not state that the project is safe, that the
engineering is valid, that a third party has vouched for it, that the publisher
is trustworthy, or that any physical conclusion holds. Those are different
claims with different evidence, and this tool refuses to make them.

| Claim | Covered here |
|---|---|
| The anchor bytes were placed outside the archive they describe | yes |
| The log holds an entry that commits to the digest of those bytes | yes |
| The entry carries a signature of the publisher key | yes |
| The entry is in the tree of the log | yes, by the inclusion proof |
| The time of the publication is verifiable | yes, by the signed checkpoint and the signed entry timestamp |
| Engineering validity | no, reported as `NOT_JUDGED` |
| Third-party identity or audit opinion | no, reported as `NOT_REVIEWED` |
| Publisher trustworthiness | no, reported as `NOT_JUDGED` |

## Why the publication is split in two

An anchor stored *inside* the archive it describes is self-declared: a single
editor can rewrite the anchor and the published records together, and the
files will still agree with each other. Such a file proves nothing about
independence.

The publication therefore has two halves, and they carry different weight.

**The carrier** is a public HTTPS object store, independent of the repository
that holds the archive. It carries the bytes of the anchor so that a verifier
can obtain them without the repository. The carrier is a *retrieval path*. The
trust of the publication does not rest on it: a carrier that loses the bytes,
or that serves other bytes, produces a mismatch, never a false agreement.

**The transparency log** is a public append only log, operated independently of
the publisher. It holds one entry that commits to the SHA-256 digest of the
anchor, that carries the publisher signature over those bytes, and that carries
the time the log gave the entry. The log signs the entry, proves that the
entry is in its tree and publishes a signed checkpoint, so the time of the
publication is verifiable and the entry cannot be rewritten unnoticed.

The consequence is that the anchor bytes alone are enough to check the
publication. The digest of the bytes locates the entry in the log, and the
entry carries the publisher key, the publisher signature and the time.

## Step 1 — obtain the anchor bytes

The anchor is a single JSON file with the schema `verify/anchor.schema.json`,
the schema `OV-EXTERNAL-ANCHOR-2`. It carries fourteen bindings; the guide
`verify/REPRODUCE.md` describes every one of them and how to reproduce the
release against it.

The bytes of the anchor are placed at a public URL by the publisher. The
publication record of the repository, `reports/release/anchor-publication.json`,
names that URL, and its schema is `verify/anchor-publication.schema.json`,
the schema `OV-ANCHOR-PUBLICATION-1`.

## Step 2 — check the publication

```
python verify/anchor_publication.py --anchor external-anchor.json
```

The tool reads the anchor bytes, computes their digest, obtains the log entry,
and checks the following, each one separately:

| Check | What it compares |
|---|---|
| `anchor_digest_matches_entry` | the digest of the bytes with the digest the entry commits to |
| `publisher_signature` | the publisher signature of the entry with the digest of the bytes |
| `inclusion_proof` | the recomputed tree root with the root the entry reports |
| `checkpoint_signature` | the signature of the checkpoint with the key of the log |
| `checkpoint_root` | the root of the checkpoint with the root of the inclusion proof |
| `signed_entry_timestamp` | the signature of the entry timestamp with the key of the log |

Add `--record reports/release/anchor-publication.json` to also compare the
record with what the log actually holds, and to fetch the anchor bytes from
the carrier URL of the record. The repository record is used automatically
when it exists and an anchor file is given.

```
python verify/anchor_publication.py --record reports/release/anchor-publication.json --json
```

The report states the verifiable time of the publication and the identity the
publisher key carries:

```
OBSERVED integrated_time             1797840252
OBSERVED publisher_identity          OceanVerify Open Source Publisher
OBSERVED publisher_key_fingerprint   80493a2da97015fb957dadfee8c481178df2b748350af73e5ce8240513cf5b26
```

## Step 3 — reproduce the release against the anchor

```
python verify/reproduce.py --anchor external-anchor.json
```

That is the OVC-08 entry point, and it is described in `verify/REPRODUCE.md`.

## What the tree head means

The size of the tree, its root hash and the checkpoint move as the log grows.
They are therefore a record of the moment of the publication and not a
binding. The tool reports a difference as a note, never as a mismatch:

```
NOTE=TREE_HEAD_ADVANCED_SINCE_THE_PUBLICATION:tree_size
```

What does not move is the index of the entry, the time of the integration, the
identifier of the log and the digest of the anchor. Those are the bindings.

## The trust root of the log

The record pins the SHA-256 digest of the public key of the log. The tool
fetches the key from the log and compares it. A substituted log key is
reported as a mismatch.

A verifier who wants to be independent of this repository compares the digest
that the record names with the key that the operator of the log publishes
elsewhere. A verifier who holds only the anchor bytes can do the same: the
entry carries the key of the publisher, and the checkpoint of the log carries
the signature of the key of the log.

## Statuses

`MATCH`, `MISMATCH`, `INDETERMINATE` and `BLOCKED`. There is no `PASS`.

| Status | Meaning |
|---|---|
| `MATCH` | every check that ran agreed |
| `MISMATCH` | a check ran and disagreed; the publication does not hold |
| `INDETERMINATE` | something could not be obtained, so nothing can be concluded |
| `BLOCKED` | the check could not start at all |

Exit codes: 0 = MATCH, 2 = MISMATCH, 3 = INDETERMINATE or BLOCKED, 1 = usage
error.

## The offline proof bundle (OVC-11A)

The publication record is a pointer. A pointer is enough for a reader who has
the network; it is not enough for a reader who has to keep the evidence. The
proof bundle holds the whole evidence of one publication, so that a reader
can check it without the network and without trusting the publisher.

    reports/release/anchor-publication/
      anchor-digest.json                    the digest and the size of the anchor
      published-tree-head.json              the state of the log at the publication
      rekor-entry.json                      the entry of the log, complete
      inclusion-proof.json                  the Merkle path of the entry
      checkpoint.txt                        the signed checkpoint of the log
      checkpoint-public-key                 the public key of the log
      publisher-certificate.pem             the certificate of the publisher
      publisher-signature                   the signature over the anchor bytes
      consistency-proof.json                the proof between the two states
      timestamp-proof.json                  a time stamp of the anchor
      publisher-key-timestamp.json          a time stamp of the publisher key
      timestamp-authority-certificate.pem   the certificate of the authority
      timestamp-authority-root.pem          the certificate of its issuer
      bundle-manifest.json                  the digest of every file above

The bytes of the anchor stay outside the bundle. They live in the archive that
the anchor describes, and the reader supplies them.

    python verify/anchor_bundle.py --bundle reports/release/anchor-publication \
                                   --anchor /path/to/external-anchor.json

What the bundle is checked for:

- every file agrees with the digest that the manifest gives it;
- the manifest agrees with `verify/anchor-bundle.schema.json`;
- the publisher signature covers the bytes of the anchor;
- the entry of the log commits to the digest of the anchor and carries the
  publisher signature;
- the Merkle path of the entry reaches the root of the signed checkpoint;
- the checkpoint verifies under the key of the log;
- the signed entry timestamp verifies under the key of the log;
- the consistency proof is recomputed, and is not read from a field of the
  bundle;
- the time stamp verifies under the certificate of the authority, and that
  certificate is checked against the certificate of its issuer.

A bundle that names a format this verifier does not know is `BLOCKED`. A
consistency proof that cannot be checked is `INDETERMINATE`, because a signed
checkpoint on its own does not tell an append only log apart from a log that
was rewritten.

### Line endings of the signed note

The signed checkpoint in the bundle is published with CRLF line endings, and
the manifest of the bundle carries the digest of the file exactly as it is
published. Two different rules meet here, and they must not be confused:

- The signature check normalizes the line endings before it verifies. A copy
  whose lines end in LF still verifies under the key of the log.
- The manifest of the bundle normalizes nothing. It carries the digest of
  the published bytes.

So a copy whose line endings were rewritten fails the manifest check while
the signature still verifies. That is a transport difference, not a signal of
tampering. Compare the file with the published bytes first, and draw a
conclusion about the archive only afterwards.

## The time stamp of a third party (OVC-11A)

A time stamp from an authority outside the publisher and outside the log is a
witness of time that neither of them can move.

The token of an authority does not carry the certificate that signed it, so
the certificate and the certificate of its issuer travel with the bundle, and
the token is checked against them offline. A name and a serial number can be
written into a certificate by anybody, so the certificate of the authority is
checked against the signature of its issuer, and the fingerprint of the
certificate is recorded in the registry of the keys of the publisher.

The bundle of this repository carries the time stamp of one authority. A
second authority in another management domain is not part of it yet, and the
manifest says so in `timestamp_authority.limitation`.

### Checking the token without the tool

The token of the authority can be checked with a stock OpenSSL and the two
certificates that travel with it inside the bundle:

```bash
IMPRINT=$(python -c "import json; print(json.load(open('reports/release/anchor-publication/timestamp-proof.json'))['imprint'])")
python -c "import base64, json; open('tsa_token.tsr', 'wb').write(base64.b64decode(json.load(open('reports/release/anchor-publication/timestamp-proof.json'))['token_der_base64']))"
openssl ts -verify -in tsa_token.tsr -digest "$IMPRINT" -CAfile reports/release/anchor-publication/timestamp-authority-root.pem
```

The imprint is the `imprint` field of `timestamp-proof.json`. It is the digest
of the anchor bytes and it is the same value as `anchor.sha256` of the
publication record, so the token is checked against the very bytes the
publication claims. The token carries no certificate of its own, which is why
the certificate of the authority and the certificate of its issuer travel
with the bundle.

### The four times and what each one states

| Time | Field | What it states |
|---|---|---|
| the anchor was written | `published_at` of the anchor | when the publisher stated the bindings |
| the log took the entry | `transparency_log.integrated_time_utc` | when the log received and signed the commitment |
| the record was written | `published_at` of the publication record | when the publisher recorded the publication |
| the authority stamped the bytes | `generated_at` of `timestamp-proof.json` | when the authority held the anchor bytes |

They are four different statements and they are not interchangeable. The time
of the publication is the time of the log: an entry cannot be integrated into
an append only log before the log has it. The stamp of the authority comes
later, because the authority is asked for it after the publication has been
made; it witnesses that the anchor bytes existed no earlier than that
moment, and it does not witness the moment of the publication. The two times
of the publisher say when the statement was written and when it was recorded,
and neither of them is a witness: they are the publisher's own word about
itself.

A reader who wants the order and not the claim reads it off the records
themselves. The three times are in `anchor-publication.json` and in
`timestamp-proof.json`, and the anchor carries its own `published_at`. In
this publication the four fall in the order above, within a few hours of one
another.

## The monitoring of the log (OVC-11B)

The record `reports/release/transparency-monitoring.json` states what was
observed of the log and when. The states are kept apart:

| State | Meaning |
|---|---|
| `NORMAL_APPEND` | the log grew and the earlier state is a prefix of the newer state |
| `TEMPORARILY_UNAVAILABLE` | the log could not be reached at that moment |
| `CONSISTENCY_UNVERIFIABLE` | the log was reached but the proof between the states could not be checked |
| `DIVERGENCE_DETECTED` | the earlier state is not a prefix of the newer state |
| `BASELINE_RECORDED` | there was no earlier observation to compare with |

A log that cannot be reached is not a log that was attacked. A signature that
verifies is not a proof that the log was not rewritten.

The witness status names the operator of every channel that was reached. Two
channels of one operator are not two witnesses, and the status stays
`NO_INDEPENDENT_WITNESS_AVAILABLE` until an observer outside that operator
records an observation of its own.

## The continuity of the keys of the publisher (OVC-11A)

The registry `reports/release/publisher-key-registry.json` records the keys
that signed the publications, the channels on which their fingerprints were
published, the handover statements of a rotation and the revocations.

The identity of the publisher stays `NOT_JUDGED`. The name inside a
certificate is a name that the holder of the key wrote, and the registry says
so in `subject_name_is_authenticated`. The policy is
`verify/PUBLISHER_KEY_POLICY.md`.

## Files

| File | Role |
|---|---|
| `verify/anchor_publication.py` | the entry point of the online check |
| `verify/anchor_bundle.py` | the entry point of the offline check of the proof bundle |
| `verify/bundle_schema.py` | the reader of the schema of the manifest |
| `verify/transparency_log.py` | the primitives: ECDSA, RSA, DER and PEM, the Merkle audit path, the consistency proof, the RFC 3161 time stamp, the canonical JSON and the signed note |
| `verify/anchor-publication.schema.json` | the schema of the publication record |
| `verify/anchor-bundle.schema.json` | the schema of the manifest of the proof bundle |
| `verify/ANCHOR_PUBLICATION.md` | this guide |
| `verify/PUBLISHER_KEY_POLICY.md` | the policy of the keys of the publisher |
| `reports/release/anchor-publication.json` | the publication record of this repository |
| `reports/release/anchor-publisher-public.pem` | the public key of the publisher, as published |
| `reports/release/anchor-publication/` | the offline proof bundle of one publication |
| `reports/release/publisher-key-registry.json` | the registry of the keys of the publisher |
| `reports/release/transparency-monitoring.json` | the monitoring record of the transparency log |

The tools read no credential and send no credential. They install nothing.

## Historical replay status and current layered interpretation (OVC-15)

The release replay record is displayed in two parts. Neither part replaces the
other.

**Historical record** (`reports/release/replay-result.json`, SHA-256
`9796271f818923f8ddee224c0a688985460d368d550448bdb0390cc9fa95eb3e`, checked at `2026-12-22T14:13:34+00:00`):

```
REPLAY_STATUS=MISMATCH
```

The archived pytest step returned exit code `1` and its tail digest is
`9de17e8bb1d5f83cdf5a1679e6cff0b6f05b62e34d1b009d8ca2f93472b01168`. The historical record is retained verbatim and is not changed to
`MATCH`.

**Current layered interpretation**
(`reports/release/replay-status-layers.json`, `OV-REPLAY-STATUS-LAYERS-2`):

| Layer | Status | Meaning |
|---|---|---|
| `ARTIFACT_INTEGRITY_STATUS` | `MATCH` | published bytes agree with the anchored digests |
| `REPLAY_EXECUTION_STATUS` | `MATCH` | every recorded replay command started and returned an integer exit; none was blocked by the environment |
| `REPLAY_EXPECTATION_STATUS` | `MISMATCH` | the archived pytest step failed its declared expectation (exit `1` instead of 0) |

`REPLAY_EXECUTION_STATUS=MATCH` states only that the execution procedure ran
as prescribed; it does not mean that tests passed. The raw execution evidence
(command, exit codes, tail digest, started/failed check counts, absence of an
environment block and execution time) is kept in the layered record. The public
replay record does not retain the full pytest stdout, so test totals and named
failure classes are recorded as `null` rather than inferred. A later full test
run on the working tree is a separate current-tree observation and is never
substituted for the archived result.

**Interpretation boundary.** File integrity, execution procedure and
expectation conformance are three different objects of judgement. The
historical status is a historical fact; the layered status is a subsequent
interpretation. Interpretation never overwrites the original record, and none
of these states establishes engineering validity, physical safety,
regulatory compliance or publisher trust.
