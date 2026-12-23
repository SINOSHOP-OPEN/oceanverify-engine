# Third-party independent reproduction (OVC-08)

This guide is for a verifier who holds **no internal credential**, **no internal
environment** and **no internal report**. Everything below runs with a stock
Python 3.9+ interpreter and the standard library only. No package install, no
account, no token, no access to anything that was not published.

## What this proves, and what it does not

A successful reproduction states one thing: the digests recomputed from the
published archive agree with the anchor **you** supplied. It does not state
that the project is safe, that the engineering is valid, that a third party has
vouched for it, that the publisher is trustworthy, or that any physical
conclusion holds. Those are different claims with different evidence, and this
tool refuses to make them.

| Claim | Covered here |
|---|---|
| The published archive is the one the anchor describes | yes, by SHA-256 |
| The archive's internal digests still recompute to the anchored values | yes |
| The public checks still pass inside the extracted copy | yes |
| Which file differs, when something differs | yes, file by file |
| Engineering validity | no, reported as `NOT_JUDGED` |
| Third-party identity or audit opinion | no, reported as `NOT_REVIEWED` |
| Publisher trustworthiness | no, reported as `NOT_JUDGED` |

## Why an external anchor

An anchor stored *inside* the archive it describes is self-declared: a single
editor can rewrite the anchor and the manifest together, and the file will
still agree with itself. Such a file proves nothing about independence.

This tool therefore accepts only an anchor you obtained yourself, from
outside the archive.

An anchor that lives inside the archive cannot agree with the archive it
describes: the content tree of that archive would have to contain the bytes
of the anchor that commits to the tree. The run therefore ends in a
disagreement, and the difference is named rather than announced:

```
FINDING=SOURCE_TREE_DIFFERS_FROM_MANIFEST
```

That is the guarantee this tool gives. It does not inspect where the anchor
file came from, so it cannot tell an inside anchor from an outside one; the
project applies the stricter rule to itself and refuses an anchor that lies
inside the verified archive, reporting `ANCHOR_INSIDE_VERIFIED_ARCHIVE` for
it.

## Step 1 — obtain the anchor

The anchor is a single JSON file. Its schema is `verify/anchor.schema.json`.
It carries fourteen bindings, in four groups.

### Where the anchor bytes are published

The anchor is not inside the archive it describes, so holding the archive is
not the same as holding an anchor. The repository publishes a record that
names where the bytes are:

```
reports/release/anchor-publication.json
```

Three fields of that record are the retrieval path:

| Field | Meaning |
|---|---|
| `anchor.carrier.url` | the public URL that carries the anchor bytes |
| `anchor.sha256` | the digest those bytes must have |
| `anchor.size_bytes` | the length of those bytes |

Fetch the bytes from the carrier URL, compute their SHA-256 and compare it
with `anchor.sha256`. When the two agree, the file you hold is the anchor
that the publication commits to; when they do not, you do not have that
anchor and nothing downstream of it means anything. The size is a second
check of the same fact and needs no computation.

The transparency log holds a commitment to that digest, never the bytes. The
entry type of this publication is `hashedrekord`, which commits to the digest
of the anchor, so the carrier is the only place the bytes are and the log is
the witness that they were made public. The record that names the carrier is
a pointer and can be edited together with the repository; it becomes usable
because the bytes it points to carry a digest that the log has committed to
under the key of the log. The record names the log entry as well, in
`transparency_log.entry_url`, so the chain from the record to the bytes to
the log can be walked without any credential.

The publication record, the proof bundle and the time stamps of the
publication are described in `verify/ANCHOR_PUBLICATION.md`.

**Source A — the content that is reproduced**

| Field | Meaning |
|---|---|
| `source_repository` | `owner/name` the archive was published from |
| `source_commit` | full 40-hex commit |
| `source_archive_sha256` | SHA-256 of the archive as you downloaded it |
| `source_content_tree_sha256` | content tree digest of the archive |

**Source B — the independent evidence baseline**

| Field | Meaning |
|---|---|
| `baseline_repository` | `owner/name` that holds the published records |
| `baseline_commit` | full 40-hex commit, pinned, never a moving branch |
| `baseline_content_tree_sha256` | content tree digest of that baseline |
| `source_tree_manifest_sha256` | SHA-256 of the published per-file tree manifest |

**Published records, read from the baseline tree**

| Field | Meaning |
|---|---|
| `release_manifest_sha256` | SHA-256 of the release manifest |
| `conformance_payload_sha256` | canonical digest of the conformance payload |
| `replay_report_sha256` | canonical digest of the replay result |
| `tool_integrity_sha256` | canonical digest of the verification tool manifest |

**Provenance of the statement itself**

| Field | Meaning |
|---|---|
| `publisher` | who published this anchor |
| `published_at` | ISO-8601 publication time |

Every field is required. A missing binding yields `INDETERMINATE`, never a
partial pass.

### Why two commits and two repositories

The published archive of one commit does not always contain the published
records: a release may point at a commit whose archive predates those very
records. Binding both sides in one anchor keeps that case reproducible:

- **Source A** is the content you reproduce — the archive, its commit and its
  content tree digest.
- **Source B** is the evidence baseline — a second, pinned commit that carries
  the records and the per-file tree manifest.

Both commits are full 40-hex identifiers. A short commit, a branch name or a
moving `main` is refused, because a baseline that can move cannot be
independently confirmed. When the baseline cannot be obtained or cannot be
tied to its commit, the result is `INDETERMINATE` — never a silent fallback to
the directory the tool happens to run in.

### Why there are two archive digests

The compressed-archive digest depends on the download endpoint and on the
compression implementation, so two verifiers who fetch the same commit from
different endpoints legitimately hold different bytes. The content tree digest
does not: it is computed over the file contents only.

The reproduction therefore treats the content tree digest as the binding that
decides the outcome, and reports the compressed-byte digest for reference. A
verifier who gets `ARCHIVE_BYTES_DIFFER` but a matching content tree digest
holds the same published content and still concludes `MATCH`.

## The content tree rule (OV-CONTENT-TREE-1)

The content tree is a list, not a byte string. The rule is fixed so that two
verifiers compute the same value from the same commit:

1. only regular files count; directories carry no content and are skipped;
2. symbolic links, hard links and special files are rejected outright — they
   have no published content semantics;
3. path components are separated by `/`, `.` components are dropped, `..`
   components and empty components are rejected (path traversal);
4. the single top-level directory that every member shares is the archive root
   and is stripped, so the endpoint-specific root name never enters the digest;
5. the remaining path is normalized to Unicode NFC;
6. two members that normalize to the same path are rejected — an exact
   duplicate is a duplicate path, a differing spelling is a normalization
   conflict;
7. the file list is sorted by the UTF-8 bytes of the normalized path;
8. the digest is SHA-256 over the canonical JSON of that list.

Archive metadata (timestamps, owner, group, permissions, pax headers) is
ignored entirely: it is not published content.

This is what makes the digest independent of the download endpoint. Two
endpoints name the archive root differently for the same commit; the root is
stripped, so both yield the same content tree.

## The per-file tree manifest (OV-TREE-MANIFEST-1)

The published tree manifest lists every regular file of the released tree with
the SHA-256 of its content. It is bound by the anchor and lives outside the
archive it describes.

Its purpose is difference localisation. When the content tree does not match,
the report does not only say that something differs — it names the files:

```json
"tree_diff": {"added": ["injected.md"], "removed": [], "changed": ["README.md"]}
```

Its schema is `verify/tree-manifest.schema.json`.

## Step 2 — run the reproduction

```bash
python verify/reproduce.py --anchor /path/to/your-anchor.json
```

Add `--json` for the full machine-readable report, or
`--archive ./release.tar.gz` to reproduce from a copy you already downloaded
instead of fetching it.

The tool then, in order:

1. fetches the published archive for the anchored commit from the public
   tarball endpoint (no credential is used or needed);
2. computes its content tree digest under OV-CONTENT-TREE-1;
3. obtains the evidence baseline at the anchored baseline commit;
4. loads the published per-file tree manifest from the baseline and compares
   it with the recomputed files, file by file;
5. extracts the archive into a clean directory outside any working tree;
6. re-runs the public checks inside that extracted copy;
7. re-computes the published digests from the baseline tree;
8. compares each one with your anchor.

### The evidence baseline

The baseline is obtained in one of three ways:

| Mode | How | What is enforced |
|---|---|---|
| download (default) | fetched from `baseline_repository` at `baseline_commit` | the baseline content tree digest must match the anchor |
| `--baseline-archive` | a local archive of the baseline commit | the baseline content tree digest must match the anchor |
| `--baseline` | a directory that is a checkout of the baseline commit | the commit it is checked out at must match the anchor; its content tree is reported, not enforced, because a working tree may carry untracked files |

A baseline that cannot be obtained or cannot be tied to its commit yields
`INDETERMINATE`. The tool never falls back to its own directory.

In the directory mode the baseline content tree is reported and not tested.
It appears in the report with `"bound": null`, and the run carries the
finding `BASELINE_CONTENT_TREE_REPORTED_NOT_ENFORCED`. A null means the
value was shown and deliberately not enforced there; it does not mean the
digest disagreed.

### The check set follows the archive

The public checks are resolved from the archive itself. A check that this
archive version does not contain is reported as
`CHECK_NOT_IN_THIS_VERSION` rather than counted as a failure, because the
archive's own contents define what could be run. A check that ran and failed
is always a failure.

## Step 3 — read the result

| Status | Exit code | Meaning |
|---|---|---|
| `MATCH` | 0 | every digest that this mode enforces agrees with your anchor |
| `MISMATCH` | 2 | a digest disagrees, or a public check failed |
| `INDETERMINATE` | 3 | evidence was missing, malformed or unreachable |
| `BLOCKED` | 3 | the request could not be carried out at all |

`MATCH` is the strongest statement this tool makes, and it is still a
statement about the software and evidence layers only. `INDETERMINATE` is
deliberately distinct from failure: missing evidence and network trouble are
reported, never converted into success.

## Step 4 — show that the check can fail

A reproduction that reports `MATCH` is only meaningful if the same procedure
reports a disagreement when something is wrong. Run the control before you
trust a positive result; it costs one altered byte.

Take a copy of the anchor, change one character of one digest in it, and run
the tool against the copy:

```bash
python -c "import json; a=json.load(open('anchor.json')); k='source_content_tree_sha256'; a[k]=('0' if a[k][0]!='0' else '1')+a[k][1:]; json.dump(a, open('tampered.json','w'), indent=2)"
python verify/reproduce.py --anchor tampered.json --json
```

The unaltered anchor still describes the published archive, so the altered
copy cannot agree with it. The report must not say `MATCH`: it must report
`MISMATCH` or `INDETERMINATE`, and the difference must be located rather
than merely announced. A tool that still answers `MATCH` after a digest was
changed is not measuring anything, and its positive result carries no
information.

The same control applies to the archive. Change one byte of one file inside
the extracted copy and reproduce against the altered tree: the tool must name
the file that differs. The per-file tree manifest exists for exactly this
purpose, so a disagreement is reported file by file:

```json
"tree_diff": {"added": ["injected.md"], "removed": [], "changed": ["README.md"]}
```

Keep the altered copies outside the tree you are verifying. The control is
meant to show that the check fails; it is not a defect of the published
archive, and an altered copy is evidence about the control, not about the
release.

## Example

```console
$ python verify/reproduce.py --anchor external-anchor.json --json
{
  "report_type": "THIRD_PARTY_REPRODUCTION",
  "status": "MATCH",
  "engineering_validity": "NOT_JUDGED",
  "trust_verification_status": "NOT_JUDGED",
  "publisher_trust": "NOT_JUDGED",
  "review_status": "NOT_REVIEWED",
  "bound": {
    "source_commit": {"bound": true},
    "source_content_tree_sha256": {"bound": true},
    "baseline_content_tree_sha256": {"bound": true},
    "source_tree_manifest_sha256": {"bound": true},
    "release_manifest_sha256": {"bound": true},
    "conformance_payload_sha256": {"bound": true},
    "replay_report_sha256": {"bound": true},
    "tool_integrity_sha256": {"bound": true}
  }
}
```

## What is deliberately not supported

- **Using an anchor from inside the archive.** Refused by design; see above.
- **Supplying an internal token to widen trust.** The tool never reads a
  credential and never sends one. Public repositories need none.
- **Following a moving baseline.** The baseline commit is pinned; a branch
  name or a short commit is refused.
- **Treating a status as an approval.** `MATCH` is a digest agreement, not an
  endorsement.
- **Extending the analysis method.** The reproduction re-runs the published
  checks; it never adds a new rule, algorithm or category.
- **Reading a digest instead of recomputing it.** Every digest is recomputed
  from file bytes. Nothing is taken on trust.

## Cross-check against the counter-repository

The release anchor is published byte-identically in both repositories. If you
have read access to the counter-repository, compare the anchor you obtained
with the one published there: an identical digest in two independently
published locations is a stronger statement than either location alone.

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
