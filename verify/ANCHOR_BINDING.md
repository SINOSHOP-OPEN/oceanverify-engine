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
| release integrity anchor | OV-RELEASE-ANCHOR-1 | `5c8ac97ed2043e55b7155a659ed8e92a72e65e38dccafb707ecdca021885b7b3` | the internal digest of the release chain, rebuilt in round 26 |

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
current_release_anchor_sha256   5c8ac97e...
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

## Per-field source map (round 27)

A digest field is only useful if a reader can tell which file it came from.
Each of the four digest fields therefore names the exact raw evidence file it
is read from and that file's byte SHA-256:

| digest field | raw evidence file | how it is read |
| --- | --- | --- |
| `current_release_anchor_sha256` | `reports/release/release-anchor.json` | raw-byte SHA-256 of the release record, value read from `anchor_sha256` |
| `witnessed_anchor_sha256` | `reports/release/anchor-publication.json` | re-parse the Rekor entry and signature record, read `anchor.sha256` |
| `timestamped_object_sha256` | `reports/release/anchor-publication/timestamp-proof.json` | verify the RFC 3161 message imprint |
| `preserved_anchor_sha256` | `reports/release/preservation-mirrors.json` | read the mirror snapshot as raw bytes, record `subject.sha256` |

The derived field `anchor_binding_status` points at no file on purpose: it is
computed from the four digests and the claim by the checker, and must never be
decided by a declared field. The checker rejects a missing source map, a
rewritten source path, a stale evidence digest, or a derived field made to
point at a file. In each case the status becomes MISMATCH, because the report
then names a different object than it claims to name.

The binding record is intentionally not part of the published-file manifest.
That keeps this a one-way dependency: refreshing the source map after a
release rebuild changes the binding record, but cannot change the publication
manifest or the release anchor that the map describes.

## Currency is not authenticity (round 28)

`source_map_status` and `source_map_authenticity` are two independent fields.

| field | allowed values | meaning |
| --- | --- | --- |
| `source_map_status` | CURRENT / STALE / INVALID | whether the recorded per-field digests match the files on disk now |
| `source_map_authenticity` | NOT_JUDGED (only) | whether those files are the ones historically witnessed |

`CURRENT` does **not** mean `AUTHENTICATED`. If one party replaced a source
file and also rewrote its `evidence_source_sha256` and the field declarations,
a local recomputation could still agree with itself and report CURRENT. That
single party can make a self-consistent story. What it cannot do is produce an
independent historical witness: the external anchor and the timestamps were
fixed before the change and still commit to the earlier object. This tool
recomputes digests but never judges authenticity, so it always reports
`source_map_authenticity=NOT_JUDGED` and rejects any attempt to declare it
`AUTHENTICATED`. A negative test covers this case: replacing both a source
file and its recorded digest leaves the map self-consistent, but the witness
chain disagrees and authenticity stays undecided.

`anchor-binding.json` is a supplementary evidence map added **after**
publication. It is not content the original release anchor committed to, is
not in the published-file manifest, and is not covered by the historical
timestamp or the external witnesses. Readers must not treat it as part of the
original published snapshot.

## How to run

```
python tools/verify_anchor_binding.py
python tools/verify_anchor_binding.py --anchor-bytes /path/to/external-anchor.json
python tools/verify_anchor_binding.py --json
python tools/refresh_anchor_binding_sources.py --check
```

The second form confirms that the bytes a reader holds are the bytes the
witnesses committed to. The fourth form checks, without writing anything,
that the source map still matches the evidence files on disk; after a release
rebuild a publisher runs `python tools/refresh_anchor_binding_sources.py` once
to restore that match. Both tools reach no network, install nothing, read no
credential and send no credential.

## What to do next

Obtaining a witness for the current release anchor is a separate publication
step. It requires fixing the current release snapshot, publishing those bytes
at a public address, obtaining a new Rekor entry and signature, a new time
stamp and a new mirror, and then recording the new digest. Until that is done,
the honest status is INDETERMINATE. The publisher does not write a witness
observation on behalf of an external party.
