# Release lifecycle and archive immutability (OVC-15 / A6)

This rule governs how a published release changes during the stability phase.
It applies to public release artefacts only. It adds no verification algorithm,
no OVE module and no new scoring system, and it publishes no implementation
parameter.

## Three principles

1. **Historical releases are immutable.** A published archive, its anchor and
   its proof bundle are retained verbatim. A new version never overwrites an
   older one.
2. **New evidence uses incremental publication.** A new external observation
   or a new evidence record references the original release anchor and does
   not modify the historical anchor. Its own publication record can carry a
   fresh binding without repacking the historical archive.
3. **Any change that affects reproduction capability requires a new version.**
   A change to the join tool's verification logic, RFC 6962 checks, replay
   tests, dependency versions or the interpretation semantics of a schema
   changes what a third party must reproduce, and therefore requires a new
   package and a new anchor.

## Change trigger table

| Change | Repack the archive | New anchor |
|---|---|---|
| Addition of an external observation record | No | A corresponding binding for the new publication record |
| Addition of a non-archive explanation document | No | Rebuilt according to the publication manifest and release policy |
| Change to source code, verifier, tests, dependencies or schema | Yes | Yes |
| Change to a file inside the archive content tree | Yes | Yes |
| Change to the package build rule | Yes | Yes |

A `source_commit` in an external anchor must always be the complete commit
whose content tree is the published archive. A later publication-record commit
may add incremental evidence without repacking that archive; the anchor's
`baseline_commit` names that later commit. A source commit and a baseline
commit are never silently conflated, and a missing or substituted source tree
is reported as a mismatch rather than repaired in place.

## Archive bytes and content tree identity

`ARCHIVE_BYTES_DIFFER` and `CONTENT_TREE_MATCH` are different statements.

- **Archive byte identity** is the SHA-256 digest of the compressed archive
  file. Compression tools, embedded timestamps, member order and metadata can
  change those bytes without changing the files inside.
- **Content tree identity** is the SHA-256 digest over the sorted list of
  `(relative path, file SHA-256)` after canonical serialization. It is
  independent of the download endpoint and of the compression implementation.

A content-tree claim requires explicit per-item checking of:

1. relative paths;
2. file byte digests;
3. file count;
4. handling of symbolic links and special files;
5. necessary file attributes and permission semantics.

When all five are verified under a declared rule, content tree agreement may
be stated. Archive byte agreement may **not** be inferred from it. Equality of
file names and file count alone never establishes content tree agreement.

## Incremental evidence and version records

Each publication keeps its own anchor, publication record and proof bundle.
Evidence added later refers to the original anchor by digest. An evidence
supplement never edits an existing record in place; a correction is a new
record that cites the earlier one. Status fields, historical verdicts and the
four-state vocabulary remain distinct and are never rewritten to make a
milestone appear complete.

Stable-phase engine version: **V1.2.9**, frozen. V1.3.0 is not started.

## Boundary

This rule states how public release artefacts change. It does not establish
engineering validity, structural safety, regulatory compliance, publisher
trust, global log consistency or long-term preservation completeness. Those
remain separate evidence targets with their own states.
