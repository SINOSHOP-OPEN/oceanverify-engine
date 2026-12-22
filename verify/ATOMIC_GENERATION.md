# Atomic generation and the single-writer rule

Round 28 replaced the write path of the shared published generators with an
atomic temp-file-plus-rename (`tools/atomic_write.py`). Round 29 records the
exact boundary of that guarantee so it is not over-claimed.

## What atomic replacement guarantees

A generator writes complete bytes to a temporary file in the target's own
directory, flushes and fsyncs it, then calls `os.replace`. A concurrent reader
sees either the complete old bytes or the complete new bytes, never a partially
written file. The temporary file and the target are on the same filesystem;
directory-level sync is platform-dependent and is not claimed here.

## What it does not guarantee

Atomic replacement is not a concurrency transaction. Two writers can each
read the same old inputs and each produce a complete file:

1. writer A reads old inputs, builds version A;
2. writer B reads newer inputs, builds version B;
3. A replaces the file;
4. B replaces it afterwards.

The final file is complete but may be the stale version A, because `os.replace`
ordered the file names, not the logical decisions. Atomic write does not
serialize writers and does not establish which input generation a writer used.

## The minimal rule used here

No lock service is introduced. The release rebuild follows four rules:

1. **One writer.** A single process performs a release-chain rebuild. Two
   rebuilds of the same chain must not run at the same time.
2. **Verify inputs before writing.** Each generator's `--check` mode is run
   first where available; the rebuild driver confirms the expected baseline
   tree before generating.
3. **Recompute outputs after writing.** After the chain completes, digests are
   recomputed from the written files and cross-checked (`verify_release_anchor`,
   `verify_publication_manifest`, `refresh_anchor_binding_sources --check`,
   the two-repo byte comparison).
4. **Freeze, then test.** The chain is rebuilt to completion, inputs are
   frozen, and only then does the full test suite start. No process writes a
   shared published file during a test run.

The build order is fixed and one-way:

```
anchor-publication-manifest (check) -> publication-manifest -> artifact
  -> release-anchor -> anchor-binding source map
```

Records with a self digest or a commit pointer (`anchor-binding.json`,
`commit-source.json`) are not in the published-file list, so refreshing them
cannot change the digests they describe.

## Generation-run record (round 30)

`reports/generation/generation-run.json` records one real rebuild:

| Field | Meaning |
| --- | --- |
| `run_id` | identifies this generation |
| `source_commit`, `source_commit_role` | fixes the input source (the contract source commit, not the round commit hash, which can be rewritten by a rebase) |
| `input_manifest_sha256` | digest of the publication manifest before the rebuild |
| `generation_started_at`, `generation_completed_at` | real UTC start and completion times |
| `output_manifest_sha256` | digest of the publication manifest after the rebuild |
| `verification_status` | one of MATCH / MISMATCH / INDETERMINATE / BLOCKED |
| `concurrency_observation` | `NOT_OBSERVED` unless an independent concurrency observation exists |

`tools/record_generation_run.py` writes it (begin/finish) using the same
atomic-replacement helper; `tools/verify_generation_run.py` is read-only and
checks field completeness, the four-state rule, time order, digest format, and
that the recorded output digest still matches the public bytes on disk.

**Boundary.** The record proves the recorded execution facts and their
internal consistency. It does not prove that no other writer existed: without
an independent concurrency observation, `concurrency_observation` stays
`NOT_OBSERVED`. A MATCH here is a record-layer verdict, not a proof of
physical single writer, engineering validity, publisher trust or an
independent audit. Like the other self-digest records it is not in the
published-file list, so it cannot form a digest cycle.

## Reliability log

The clean full-suite result is the acceptance basis. The first run and the
clean rerun are kept as separate raw records; the first run's exit code is
never rewritten to success. Each record should be kept with its source commit
so a third party can distinguish a first failure, an environment issue and the
final delivered result.

This document is a process and evidence-layer rule. It makes no claim about
engineering validity, physical safety, regulatory compliance or publisher
trust.
