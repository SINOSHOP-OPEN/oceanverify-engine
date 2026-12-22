# Anchor binding: which object does a witness commit to

A proof commits to the digest of one object. It does not commit to the digest
of another object that happens to be published later. This document explains
why the publication of round 25 needed a new binding check and how to read its
result. It makes no claim about engineering validity, physical safety,
regulatory compliance or the trustworthiness of the publisher.

## Two different anchors

Two anchors are named on purpose. They are not interchangeable.

| object | schema | digest | role |
| --- | --- | --- | --- |
| external anchor | OV-EXTERNAL-ANCHOR-2 | `a73cd4a2b7ca77003bc496768e4fc73ace6d3a06377ae9cc316da99dcee94cde` | the fixed publication snapshot; the bytes live outside the archive they describe |
| release integrity anchor | OV-RELEASE-ANCHOR-1 | `4cc1e9c8eee641da1d8a6de97e42db0410dffc2bb34adfab4973b2fac870a539` | the internal digest of the release chain, rebuilt in round 25 |

The external anchor is the object that the outside world witnessed. Its bytes
were published at a public address, committed to a Rekor entry that carries the
publisher signature and an inclusion proof, stamped by an independent time
authority, and mirrored by a long term archive. The release integrity anchor
is a different object. Round 25 rebuilt the publication manifest, the artifact
list and the release integrity anchor, so its digest changed.

## Why the old proofs do not move

The Rekor entry, the publisher signature, the inclusion proof, the RFC 3161
time stamp and the mirror all commit to the digest of the external anchor. The
rebuilt release integrity anchor did not exist when those witnesses were
obtained. A witness cannot commit in advance to a digest that had not been
produced. Nothing in the old evidence can be relabelled as evidence for the
new digest.

The tool reads, independently, the digest that each witness commits to:

- `reports/release/anchor-publication.json` - the Rekor entry and signature;
- `reports/release/anchor-publication/bundle-manifest.json` - the bundle;
- `reports/release/anchor-publication/timestamp-proof.json` - the time stamp;
- `reports/release/preservation-mirrors.json` - the long term mirror.

## What the tool reports

```
current_release_anchor_sha256   4cc1e9c8...
witnessed_anchor_sha256         a73cd4a2b...
timestamped_object_sha256       a73cd4a2b...
preserved_anchor_sha256         a73cd4a2b...
anchor_binding_status           INDETERMINATE
```

The five fields are reported separately. The binding status has this meaning:

| condition | status |
| --- | --- |
| the witnesses disagree with one another | MISMATCH |
| a claim says the historical proofs bind the current release anchor but the digests differ | MISMATCH |
| a claim says the current release anchor is witnessed but the digests differ | MISMATCH |
| the report restates a digest that the witnesses do not commit to | MISMATCH |
| no such claim, and the current release anchor has no witness of its own | INDETERMINATE |
| the current release anchor is itself witnessed | MATCH |

The published state is INDETERMINATE. The current release anchor has no
external witness yet. That is a statement about the evidence, not a failure of
the software that produced it.

## The fixed snapshot still describes the current files

The external anchor references six digests of the publication. Recomputing
them from the current files gives the values the external anchor names:

- conformance payload, canonical digest;
- release manifest, raw digest;
- source archive digest;
- source tree manifest, raw digest;
- replay report, canonical digest with `checked_at` excluded;
- verification tool manifest, canonical digest.

All six match. This says the fixed snapshot still describes the files that are
published today. It does **not** give the rebuilt release integrity anchor a
witness, and it is not a statement that nothing changed anywhere in the
project.

## No circular digest dependency

The witnessed snapshot is fixed first. The witness records are added
afterwards as independent evidence. The tool reads the witness digests from
the witness records themselves and never derives them from the release anchor
it is asked to check. Attaching a witness to a snapshot therefore does not
change the bytes of the snapshot it describes. A report that renamed the
witnessed digest to the release anchor digest is rejected.

## How to run

```
python tools/verify_anchor_binding.py
python tools/verify_anchor_binding.py --anchor-bytes /path/to/external-anchor.json
python tools/verify_anchor_binding.py --json
```

The second form confirms that the bytes a reader holds are the bytes the
witnesses committed to. The tool reaches no network, installs nothing, reads
no credential and sends no credential.

## What to do next

Obtaining a witness for the current release anchor is a separate publication
step. It requires fixing the current release snapshot, publishing those bytes
at a public address, obtaining a new Rekor entry and signature, a new time
stamp and a new mirror, and then recording the new digest. Until that is done,
the honest status is INDETERMINATE. The publisher does not write a witness
observation on behalf of an external party.
