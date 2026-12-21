# Third-party independent reproduction (OVC-08)

This guide is for a verifier who holds **no internal credential**, **no internal
environment** and **no internal report**. Everything below runs with a stock
Python 3.9+ interpreter and the standard library only. No package install, no
account, no token, no access to anything that was not published.

## What this proves, and what it does not

A successful reproduction states one thing: the digests recomputed from the
published archive agree with the anchor **you** supplied. It does not state
that the project is safe, that the engineering is valid, that a third party has
vouched for it, or that any physical conclusion holds. Those are different
claims with different evidence, and this tool refuses to make them.

| Claim | Covered here |
|---|---|
| The published archive is the one the anchor describes | yes, by SHA-256 |
| The archive's internal digests still recompute to the anchored values | yes |
| The public checks still pass inside the extracted copy | yes |
| Engineering validity | no, reported as `NOT_JUDGED` |
| Third-party identity or audit opinion | no, reported as `NOT_REVIEWED` |

## Why an external anchor

An anchor stored *inside* the archive it describes is self-declared: a single
editor can rewrite the anchor and the manifest together, and the file will
still agree with itself. Such a file proves nothing about independence.

This tool therefore accepts only an anchor you obtained yourself, from
outside the archive. If the anchor lives inside the archive, the tool refuses
to treat it as an anchor at all.

## Step 1 — obtain the anchor

The anchor is a single JSON file. Its schema is `verify/anchor.schema.json`.
It carries ten bindings:

| Field | Meaning |
|---|---|
| `source_repository` | `owner/name` the archive was published from |
| `source_commit` | full 40-hex commit |
| `source_archive_sha256` | SHA-256 of the archive as you downloaded it |
| `source_content_tree_sha256` | digest over the sorted (path, file sha256) pairs of the archive content |
| `release_manifest_sha256` | SHA-256 of the release manifest inside the archive |
| `conformance_payload_sha256` | canonical digest of the conformance payload |
| `replay_report_sha256` | canonical digest of the replay result |
| `tool_integrity_sha256` | canonical digest of the verification tool manifest |
| `publisher` | who published this anchor |
| `published_at` | ISO-8601 publication time |

Every field is required. A missing binding yields `INDETERMINATE`, never a
partial pass.

### Why there are two archive digests

The compressed-archive digest depends on the download endpoint and on the
compression implementation, so two verifiers who fetch the same commit from
different endpoints legitimately hold different bytes. The content tree digest
does not: it is computed over the file contents only.

The reproduction therefore treats the content tree digest as the binding that
decides the outcome, and reports the compressed-byte digest for reference. A
verifier who gets `ARCHIVE_BYTES_DIFFER` but a matching content tree digest
holds the same published content and still concludes `MATCH`.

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
2. checks the archive content tree digest against your anchor, and reports the
   compressed-byte digest for reference;
3. extracts it into a clean directory outside any working tree;
4. re-runs the public checks inside that extracted copy;
5. re-computes the published digests from the evidence baseline;
6. compares each one with your anchor.

### The evidence baseline

The archive supplies the reproduced code and corpus. The published evidence
records — the release manifest, the conformance payload, the replay result and
the verification tool manifest — are read from the **baseline tree**, which
defaults to the tree this tool runs in.

This split matters because a published release may point at a commit whose
archive predates those very records. Reading the evidence from the baseline
keeps the reproduction possible for such a release, while the code and corpus
that are actually re-run still come from the archive.

Use `--baseline <dir>` to point at a different evidence tree.

### The check set follows the archive

The public checks are resolved from the archive itself. A check that this
archive version does not contain is reported as
`CHECK_NOT_IN_THIS_VERSION` rather than counted as a failure, because the
archive's own contents define what could be run. A check that ran and failed
is always a failure.

## Step 3 — read the result

| Status | Exit code | Meaning |
|---|---|---|
| `MATCH` | 0 | every recomputed digest agrees with your anchor |
| `MISMATCH` | 2 | a digest disagrees, or a public check failed |
| `INDETERMINATE` | 3 | evidence was missing, malformed or unreachable |
| `BLOCKED` | 3 | the request could not be carried out at all |

`MATCH` is the strongest statement this tool makes, and it is still a
statement about the software and evidence layers only. `INDETERMINATE` is
deliberately distinct from failure: missing evidence and network trouble are
reported, never converted into success.

## Example

```console
$ python verify/reproduce.py --anchor external-anchor.json --json
{
  "report_type": "THIRD_PARTY_REPRODUCTION",
  "status": "MATCH",
  "engineering_validity": "NOT_JUDGED",
  "trust_verification_status": "NOT_JUDGED",
  "review_status": "NOT_REVIEWED",
  "bound": {
    "source_commit": {"bound": true},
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
