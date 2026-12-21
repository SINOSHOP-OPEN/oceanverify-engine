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

## Files

| File | Role |
|---|---|
| `verify/anchor_publication.py` | the entry point of this check |
| `verify/transparency_log.py` | the primitives: ECDSA, DER and PEM, the Merkle audit path, the canonical JSON and the signed note |
| `verify/anchor-publication.schema.json` | the schema of the publication record |
| `reports/release/anchor-publication.json` | the publication record of this repository |
| `reports/release/anchor-publisher-public.pem` | the public key of the publisher, as published |

The tools read no credential and send no credential. They install nothing.
