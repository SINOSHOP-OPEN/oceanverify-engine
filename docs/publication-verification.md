# Bilingual Publication Integrity and Release Anchor

This document describes the OVC-06 and OVC-07 method-layer additions. They add
no analysis algorithm and publish no implementation parameter. They only make
the public README and the release evidence reproducible and tamper-evident.

## Single bilingual content source

`docs/i18n/content.yaml` is the only hand-maintained source for the platform
README files. `render_readme.py` generates:

- `generated/github/README.md` — English, the GitHub reference version.
- `generated/gitee/README.md` — Simplified Chinese, the Gitee priority version.

Each generated file declares its locale and links to the other language. The
root README of each repository keeps its established language and links to the
generated platform versions. Neither platform README is edited by hand from
now on; `render_readme.py --check --all` fails if a generated file is stale.

`docs/i18n/terminology.json` holds fixed technical terms.
`docs/i18n/protected-facts.json` holds public facts that translation must not
alter: project identifiers, E1–E5, P1–P5, execution states, outcome enums,
replay statuses, versions, the measured-versus-declared distinction and the
engineering verification boundary.

## Five publication layers

`python tools/verify_publication.py` runs, in order:

| Layer | Tool | Rule |
|---|---|---|
| freshness | `render_readme.py --check --all` | stale generated file is FAIL |
| L1 / L2 | `verify_locale.py` | locale declaration matches platform; language decided by declaration, function words, heading words and Chinese semantic fragments, with code, links, identifiers and protected facts excluded |
| L3 | `verify_translation.py` | ordered section ids and required blocks are identical |
| L4 | `verify_protected_facts.py` | every protected token appears verbatim in both languages |
| evidence | `verify_decision_structure.py` | full per-case decision structure, identical in both repositories |

`verify_remote_readme.py` is the L5 remote check. It compares the actually
published README with the generated file. An unreachable remote is reported as
INDETERMINATE and never as PASS. It is run with `--with-remote` in an online
environment.

## External release anchor (OVC-07)

`reports/release/release-anchor.json` binds, in one record that is byte-identical
in both repositories:

- the full release commit;
- the source archive SHA-256;
- the release manifest SHA-256;
- the conformance payload SHA-256;
- the contract, fixture baseline and tool-manifest canonical digests;
- the artifact-list SHA-256;
- the publication-tool-manifest SHA-256;
- a declared runtime identity.

`verify_release_anchor.py` recomputes every bound field and checks the anchor
self-digest. `verify_anchor_mirror.py` compares the anchor with the counterpart
repository; an unreachable counterpart is INDETERMINATE, never PASS. The anchor
is stored separately from the manifest and artifact list it describes, so a
single-repo rewrite cannot keep it internally consistent.

## External anchor independence (R07-01/R07-02)

The in-repo `release-anchor.json` is self-declared: it lives inside the archive
it describes. `tools/verify_external_anchor.py` checks an anchor supplied by
the verifier from OUTSIDE the archive. It never promotes a declaration into a
trusted anchor by itself.

An external anchor must bind all of: `source_repository`, full 40-hex
`source_commit`, `source_archive_sha256`, `release_manifest_sha256`,
`conformance_payload_sha256`, `replay_report_sha256`,
`tool_integrity_sha256`, `publisher` and `published_at` (ISO-8601 time proof).
Missing any binding yields INDETERMINATE, never a complete MATCH. An anchor
placed inside the archive is BLOCKED as self-declared. Each digest is recomputed
against the archive's actual files; a substituted anchor, forged publisher or
changed archive is reported as MISMATCH / INDETERMINATE.

```
python tools/verify_external_anchor.py --anchor /path/to/external-anchor.json --json
```

`SIGNATURE_VERIFIED` means only that a cryptographic signature verified; it
does not establish the signer's trusted identity. `MAC_VERIFIED` is a symmetric
MAC and never substitutes for independent identity authentication. The
verification tool stays outside the archive's tool-digest manifest on purpose:
an anchor verifier must not be anchored by the very archive it checks.

## Public publication of the external anchor (OVC-10)

An external anchor that is stored inside the archive it describes is
self-declared: one editor can rewrite the anchor and the published records
together, and the files still agree with each other. The anchor of a release
is therefore published outside that archive, in two halves that carry
different weight.

The carrier is a public HTTPS object store that holds the bytes of the
anchor. It is a retrieval path; the trust of the publication does not rest on
it. The transparency log is a public append only log operated independently of
the publisher. It holds one entry that commits to the SHA-256 digest of the
anchor, that carries the publisher signature over those bytes and that
carries the time the log gave the entry. It also publishes a signed
checkpoint, so the time of the publication is verifiable and the entry cannot
be rewritten unnoticed.

`reports/release/anchor-publication.json` is the publication record, its
schema is `OV-ANCHOR-PUBLICATION-1`, and the published public key of the
publisher sits next to it. The tree head of an append only log moves as
entries are added, so the size of the tree, its root hash and the checkpoint
are recorded as an observation of the moment of the publication and are never
a binding; a verifier reports a difference as a note and never as a mismatch.
The bindings are the index of the entry, the integration time, the identifier
of the log and the digest of the anchor.

`verify/anchor_publication.py` is the third-party entry point. It uses the
standard library only, it reads no credential and it sends no credential. It
checks the digest of the bytes against the entry, the publisher signature
against that digest, the inclusion proof against the reported tree root, the
signed checkpoint against the key of the log and the signed entry timestamp
against the key of the log.

The bundle a verifier takes is published with its digests in
`verify/anchor-publication-manifest.json`.
`verify_anchor_publication_integrity.py` recomputes them and
`verify_anchor_publication_mirror.py` compares them with the counterpart
repository. The private key of the publisher is not part of the bundle and
never is.

The publication record is a pointer and never a trust root on its own: the
trust rests on the transparency log, which is operated independently of the
publisher, and on the publisher signature that the log carries. A MATCH states
that the anchor bytes, the log entry, the publisher signature and the
signatures of the log agree with each other. It states nothing about
engineering validity, physical safety or regulatory compliance, and it never
states that the publisher is trustworthy.

## Independent reproduction and long term preservation (OVC-11)

The publication record is a pointer. The offline proof bundle that OVC-11
adds holds the whole evidence of one publication, so that a reader can check
it without the network and without trusting the publisher: the entry of the
transparency log, the Merkle path of that entry, the signed checkpoint, the
public key of the log, the certificate and the signature of the publisher, the
state of the log at the moment of the publication, a consistency proof between
the two states, and time stamps of a third party over the anchor and over the
key of the publisher.

| Artefact | Role |
|---|---|
| `reports/release/anchor-publication/` | the offline proof bundle of one publication |
| `verify/anchor_bundle.py` | the third-party entry point that reads it offline |
| `verify/anchor-bundle.schema.json` | the schema of the manifest of the bundle |
| `reports/release/transparency-monitoring.json` | what was observed of the log, and when |
| `reports/release/publisher-key-registry.json` | the keys of the publisher, their channels and their rotation |
| `verify/PUBLISHER_KEY_POLICY.md` | the policy of the keys of the publisher |

The bytes of the anchor stay outside the bundle: they live in the archive
that the anchor describes and the reader supplies them. The consistency proof
is recomputed by the reader and is never read from a field of the bundle. A
bundle that names a format the reader does not know is `BLOCKED`, and a
consistency proof that cannot be checked is `INDETERMINATE`.

The monitoring record keeps four states apart: a normal append, a log that
cannot be reached at that moment, a log whose consistency cannot be verified,
and a detected divergence. A log that cannot be reached is not a log that was
attacked, and a signature that verifies is not a proof that the log was not
rewritten. The witness status names the operator of every channel: two
channels of one operator are not two witnesses.

The registry of the keys of the publisher records the channels on which the
fingerprints were published, the handover statements of a rotation and the
revocations. The trust of the publisher stays `NOT_JUDGED`, and the name
inside a certificate stays a name that the holder of the key wrote.

The third-party reproduction registry still holds no external record. The
project publishes the tools and the guide and does not write into it.

## Status vocabulary

`MATCH`, `MISMATCH`, `INDETERMINATE` and `BLOCKED` describe software and evidence
only. They are not proof of physical validity, structural safety or regulatory
compliance, and they are not an engineering acceptance certificate.

## Commands

```
python tools/render_readme.py --check --all
python tools/verify_publication.py
python tools/verify_release_anchor.py
python tools/verify_anchor_mirror.py --self SINOSHOP-OPEN/oceanverify-engine
python tools/verify_external_anchor.py --anchor /path/to/external-anchor.json
python tools/verify_anchor_publication.py
python tools/verify_anchor_publication_integrity.py
python tools/verify_anchor_publication_mirror.py --self SINOSHOP-OPEN/oceanverify-engine
python verify/anchor_publication.py --record reports/release/anchor-publication.json
python tools/verify_remote_readme.py        # online only
```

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

## Release lifecycle and archive immutability (OVC-15)

`standards/release-lifecycle.md` fixes what changes a published release during
the stability phase. Historical releases are immutable; new evidence is added
through incremental publication that references the original anchor; any
change that affects reproduction capability requires a new package and a new
anchor. `ARCHIVE_BYTES_DIFFER` describes archive byte identity only, while
`CONTENT_TREE_MATCH` is defined over the sorted list of relative paths and
file digests and requires five explicit checks. The frozen engine version is
V1.2.9.

The external adoption entry is specified in
`registry/agent-executions/P4_INVITATION.md` and
`registry/agent-executions/OVC11C_ACCEPTANCE.md`, including the three identity
layers, the `identity_verification_scope` field, the maintainer's six
independence checks R1–R6, one master record and non-overwriting evidence
supplements. The public conclusion-level interface contract study is in
`docs/simulation-public-interface-study.md`; it is a contract review only and
contains no implementation.
