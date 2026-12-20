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
python tools/verify_remote_readme.py        # online only
```
