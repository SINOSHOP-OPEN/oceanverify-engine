# Changelog

## OVC-11 - 2026-12-21 (independent reproduction and long term preservation of the transparency log)

- Feature freeze retained: no new analysis algorithm, no new OVE module, no
  change of the engine release version. This entry adds evidence
  infrastructure and the tools that read it.
- The publication record of OVC-10 is a pointer. It is enough for a reader
  who has the network and it is not enough for a reader who has to keep the
  evidence. The offline proof bundle `reports/release/anchor-publication/`
  now holds the whole evidence of one publication: the entry of the log, the
  Merkle path of that entry, the signed checkpoint of the log, the public key
  of the log, the certificate and the signature of the publisher, the state of
  the log at the moment of the publication, a consistency proof between the
  two states, and time stamps of a third party over the anchor and over the
  key of the publisher.
- The bytes of the anchor stay outside the bundle. They live in the archive
  that the anchor describes, and the reader supplies them. An anchor that is
  kept inside its own evidence proves nothing.
- New third-party entry point `verify/anchor_bundle.py`: it reads the bundle
  and the bytes of the anchor, reaches no network at all, installs nothing
  and reads no credential. The consistency proof is recomputed and is not
  read from a field of the bundle. A bundle that names a format this verifier
  does not know is `BLOCKED`; a consistency proof that cannot be checked is
  `INDETERMINATE`, because a signed checkpoint on its own does not tell an
  append only log apart from a log that was rewritten.
- The token of a time stamp authority does not carry the certificate that
  signed it. The certificate of the authority and the certificate of its
  issuer therefore travel with the bundle, and the token is checked against
  them offline. The primitives gained the RSA path of PKCS#1 v1.5, the
  elliptic curve path of P-384, the reading of a CMS SignedData and the
  checking of the signature of an issuer over a certificate.
- The log is sharded and it publishes its state with CRLF line endings while
  it signs the note with LF line endings. The parser accepts both and the
  signature is checked against the form that was signed.
- New record OV-TRANSPARENCY-MONITORING-1: `reports/release/transparency-monitoring.json`
  states what was observed of the log and when, and keeps the states apart.
  A log that cannot be reached is `TEMPORARILY_UNAVAILABLE` and not an
  attack; a log that is reached but whose consistency proof cannot be checked
  is `CONSISTENCY_UNVERIFIABLE` and not a healthy log; a log whose earlier
  state is not a prefix of the newer state is `DIVERGENCE_DETECTED`. The
  witness status names the operator of every channel that was reached: two
  channels of one operator are not two witnesses, and the status stays
  `NO_INDEPENDENT_WITNESS_AVAILABLE` until an observer outside that operator
  records an observation of its own.
- New record OV-PUBLISHER-KEY-REGISTRY-1: `reports/release/publisher-key-registry.json`
  records the keys that signed the publications, the channels on which their
  fingerprints were published, the handover statements of a rotation and the
  revocations. The policy is `verify/PUBLISHER_KEY_POLICY.md`. The identity of
  the publisher stays `NOT_JUDGED`: the name inside a certificate is a name
  that the holder of the key wrote.
- New schema `verify/anchor-bundle.schema.json` and the reader
  `verify/bundle_schema.py` that checks a manifest against it. The reader
  knows only the part of the schema language the manifest uses, and a schema
  that uses a keyword it does not know is reported as unsupported instead of
  being half applied.
- The manifest of the bundle now names the formats it uses: the generation of
  the log API, the format of the entry, the format of the checkpoint, the
  mechanism of the time stamp and the version of the verification profile. A
  bundle that names a format a verifier does not know is refused.
- The third-party reproduction registry still holds no external record. The
  project publishes the tools and the guide and does not write into that
  registry.

## OVC-10 — 2026-12-21 (public publication of the external anchor)

- Feature freeze retained: no new analysis algorithm and no new OVE module.
  The engine release version is unchanged; this entry adds publication-side
  evidence infrastructure only.
- The external anchor of a release is now published outside the archive it
  describes. An anchor that lives inside that archive is self-declared: one
  editor can rewrite the anchor and the published records together, and the
  files still agree with each other. The publication therefore has two halves
  that carry different weight.
  - The carrier is a public HTTPS object store that holds the bytes of the
    anchor. It is a retrieval path. The trust of the publication does not rest
    on it, and a carrier that loses or alters the bytes produces a mismatch
    rather than a false agreement.
  - The transparency log is a public append only log operated independently of
    the publisher. It holds one entry that commits to the SHA-256 digest of
    the anchor, that carries the publisher signature over those bytes and that
    carries the time the log gave the entry. It also publishes a signed
    checkpoint, so the time of the publication is verifiable and the entry
    cannot be rewritten unnoticed.
- The concrete instance published with this entry uses the sigstore Rekor log
  as the witness and a public HTTPS paste service as the carrier. The entry
  identifier, the integration time, the identifier of the log, the digest of
  the public key of the log and the carrier URL are recorded in
  `reports/release/anchor-publication.json`. The private key of the publisher
  stays outside the repository and is never published.
- New public record OV-ANCHOR-PUBLICATION-1: the publication record, with the
  anchor digest, the carrier, the publisher key and signature, the log entry
  and the tree head observed at the moment of the publication. Its schema is
  `verify/anchor-publication.schema.json`.
- The tree head of an append only log moves as entries are added. The size of
  the tree, its root hash and the checkpoint are therefore recorded as an
  observation of that moment and are never a binding. The verifier reports a
  difference as a note and never as a mismatch. The bindings are the index of
  the entry, the integration time, the identifier of the log and the digest of
  the anchor.
- New third-party entry point `verify/anchor_publication.py`: it obtains the
  anchor bytes, computes their digest, obtains the log entry and checks the
  digest against the entry, the publisher signature against the digest, the
  inclusion proof against the reported tree root, the signed checkpoint
  against the key of the log, and the signed entry timestamp against the key
  of the log. It reports MATCH, MISMATCH, INDETERMINATE or BLOCKED and never
  PASS.
- The check uses the standard library only. It carries its own
  implementation of ECDSA over the NIST P-256 curve, of the deterministic
  nonce generation of RFC 6979, of the DER and PEM and X.509 parsing it
  needs, of the RFC 6962 inclusion proof, of the signed note and of the
  canonical JSON. It reads no credential and sends no credential.
- New public bundle manifest OV-ANCHOR-PUBLICATION-MANIFEST-1 in
  `verify/anchor-publication-manifest.json`, with a rebuild tool
  (`tools/rebuild_anchor_publication_manifest.py`) that recomputes the whole
  file, an integrity check (`tools/verify_anchor_publication_integrity.py`)
  and a cross-repository mirror check
  (`tools/verify_anchor_publication_mirror.py`). A digest of a file nobody
  noticed therefore cannot stay stale.
- New publisher-side tool `tools/publish_anchor.py`: it reads the anchor
  bytes, signs them, places them at the carrier, writes the log entry and
  writes the publication record. It refuses an anchor that lives inside the
  repository, and it reuses an existing log entry instead of writing a second
  one for the same statement.
- The publisher public key is published with the record, and the internal
  check `tools/verify_anchor_publication.py` confirms that the published key
  is the one the record names, that its digest agrees and that the publisher
  signature really covers the digest of the anchor. It runs offline by
  default; the remote half is available with its online switch.
- The carrier host is refused when it belongs to the repository that holds
  the archive, so the anchor can never be pulled back under the control of
  the publishing party by a change of configuration.
- The publication record states the boundary of what it says: it is a pointer,
  never a trust root on its own, and the trust rests on the transparency log
  and on the publisher signature. It says nothing about engineering validity,
  physical safety, regulatory compliance and never states that the publisher
  is trustworthy.
- The bundle is byte-identical in both applying repositories, so a verifier
  can take it from either one.

## OVC-09 — 2026-12-21 (third-party reproduction registry, OVC-08 evidence hardening)

- Feature freeze retained: no new analysis algorithm and no new OVE module.
  The engine release version is unchanged; this entry adds publication-side
  evidence infrastructure only.
- Correction to the OVC-08 entry below. The content tree digest as first
  published was computed over the archive member names, and those names carry
  the endpoint-specific root directory. Two download endpoints therefore
  produced two different digests for the same commit, so the claim that the
  value does not depend on the download endpoint did not hold. The rule is now
  fixed as OV-CONTENT-TREE-1: path components are separated by a slash, dot
  components are dropped, traversal and empty components are refused, the
  single shared top-level directory is stripped as the archive root, the
  remaining path is normalized to Unicode NFC, two members that normalize to
  the same path are refused, and the file list is sorted by the UTF-8 bytes of
  the path before it is hashed. Archive metadata is ignored entirely. Two
  endpoints of the same commit now yield one digest.
- New public record OV-TREE-MANIFEST-1: the per-file tree manifest of a
  published tree, with the SHA-256 of every regular file. It is bound by the
  external anchor and lives outside the archive it describes. When the
  recomputed tree does not match, the reproduction names the files that were
  added, removed or changed instead of only reporting that something differs.
- The anchor moved to OV-EXTERNAL-ANCHOR-2 with fourteen bindings in two
  independent sources. Source A describes the reproduced content: the
  repository, the commit, the archive digest and the content tree digest.
  Source B describes the evidence baseline: a second repository, a second
  pinned commit, its content tree digest and the per-file tree manifest. The
  four published record digests and the publisher identity complete the
  anchor. Both commits are full 40-hex identifiers; a short commit or a
  moving branch is refused.
- The baseline is no longer the directory the tool happens to run in. It is
  obtained from the anchored baseline commit, and a baseline that cannot be
  obtained or cannot be tied to its commit yields INDETERMINATE instead of a
  silent fallback.
- The report states the publisher trust status separately: a matching digest
  is not evidence of a trustworthy publisher.
- New repository-side tools, byte-identical in both applying repositories:
  `tools/release_git.py`, `tools/verify_source_tree_manifest.py`,
  `tools/verify_external_anchor.py` (rebuilt for the two-source anchor),
  `tools/rebuild_reproduce_manifest.py` and
  `tools/rebuild_publication_manifest.py`. The rebuild tools recompute a whole
  manifest, so a digest of a file nobody noticed cannot stay stale.
- The release anchor now also verifies every file the artifact list names,
  instead of binding the list alone.
- Negative tests cover content modification, file addition, file removal, path
  substitution, member reordering, a different archive root name, a different
  compression variant, duplicate paths, a Unicode normalization conflict, a
  symbolic link member, path traversal, an absolute path, anchor
  substitution, a substituted tree manifest, a substituted baseline tree, an
  unavailable baseline, a baseline that cannot be tied to a commit, and the
  incomplete anchor cases.
- OVC-09 adds a third-party reproduction registry in the policy repository:
  a record structure, a blank template, a fully synthetic worked example, an
  append-only index and a check that enforces the rules. A record is written
  by the party that ran the reproduction, so the publishing project cannot
  submit a third party's conclusion. The status is MATCH, MISMATCH,
  INDETERMINATE or BLOCKED, never PASS. The verdict fields stay at
  NOT_JUDGED and NOT_REVIEWED. The environment summary carries no credential,
  no private host path and no private network detail. The check has a
  self-test that proves every rule is refused on synthetic records.
- The published source tree manifest is now part of the release record, and
  the release manifest carries the content tree digest and the tree manifest
  digest next to the digests it already carried.
- An archive that carries no single top-level directory is a tree in itself.
  The extraction root is now taken from the content tree rule instead of from
  the directory listing, so a locally produced archive is extracted and
  reproduced like a published one.

## OVC-08 — 2026-12-21 (third-party independent reproduction)

- The content tree and anchor statements in this entry are superseded by the
  OVC-09 entry above, which fixes the content tree rule and moves the anchor
  to two independent sources. The entry is kept as the record of what was
  published at that point.

- Feature freeze retained: no new analysis algorithm and no new OVE module.
  The engine release version is unchanged; OVC-08 adds a publication-side
  reproduction entry point only.
- New public bundle `verify/`, byte-identical in both applying repositories:
  `reproduce.py` (standard library only), `REPRODUCE.md` (guide),
  `anchor.schema.json` (anchor structure) and `reproduce-manifest.json`
  (published digests of the bundle).
- A verifier holding no internal credential, no internal environment and no
  internal report can obtain the published archive, check an anchor that
  originates from OUTSIDE that archive, and reproduce the public decision
  results with one command.
- The reproduction refuses an anchor that lives inside the archive it
  describes: such an anchor is self-declared and cannot establish
  independence.
- The anchor carries ten bindings. Two of them describe the archive: the
  compressed-byte digest and a content tree digest computed over the sorted
  (path, file sha256) pairs. The compressed-byte digest depends on the
  download endpoint and on the compression implementation, so it is reported
  for reference; the content tree digest is the binding that decides the
  outcome. A verifier who fetches the same commit from a different endpoint
  therefore still reproduces the published content.
- The archive supplies the reproduced code and corpus. The published evidence
  records are read from an evidence baseline, which defaults to the tree the
  verifier obtained and can be pointed elsewhere with `--baseline`. A
  published release may point at a commit whose archive predates those very
  records, so the archive alone is not always a sufficient evidence baseline.
- The public checks are resolved from the archive itself. A check that the
  archive version does not contain is reported as CHECK_NOT_IN_THIS_VERSION
  rather than counted as a failure; a check that ran and failed is always a
  failure.
- Statuses are MATCH / MISMATCH / INDETERMINATE / BLOCKED. A MATCH states that
  the recomputed digests agree with the verifier-supplied anchor. Engineering
  validity stays NOT_JUDGED, third-party identity and review stay
  NOT_REVIEWED. A match is never an audit opinion, never an engineering
  validity statement and never a safety claim.
- Negative tests cover content substitution, archive substitution, anchor
  substitution, commit substitution, publisher forgery, time-proof forgery,
  missing bindings, malformed fields, unavailable anchors, unreachable
  archives, the same content under a different compression variant and the
  engineering-validity boundary.
- `tools/verify_reproduce_integrity.py` checks the bundle against its
  published digests; `tools/verify_reproduce_mirror.py` checks that the
  counterpart repository publishes the same bytes. Both are required CI
  checks in both repositories. The reproduction tool is deliberately NOT part
  of the internal tool-integrity manifest, so it stays distributable without
  the internal tool chain.

## 1.2.9 — 2026-12-20 (release integrity anchors & trust-root separation)

- Feature freeze retained: no new analysis algorithm and no new OVE module.
- Trust-root fields in the evidence manifest: full 40-hex `source_commit`,
  `source_repository` and `trust_policy_version` (manifest schema 1.1). Entry
  source commits are full 40-hex; a cross-version or cross-commit link is
  reported, never silently accepted.
- Verification class separation in signature verification: HMAC-SHA256 yields
  `MAC_VERIFIED` (symmetric MAC only); asymmetric schemes yield
  `SIGNATURE_VERIFIED` when a provider verifies them. Neither is a public-key
  identity claim for a symmetric key.
- Evidence-chain audit separates `chain_status` (CHAIN_COMPLETE /
  CHAIN_INCOMPLETE / CHAIN_MISMATCH), `integrity_status`,
  `trust_verification_status` and `engineering_validity=NOT_JUDGED`. Replay
  match still never produces an engineering PASS.
- OVC-07 `audit-package` CLI: build a read-only third-party audit package with
  per-file SHA-256 digest manifest, aggregate tree digest, the public audit
  result and external anchors (`source_commit`, `tarball_sha256`) declared by
  the verifier. Local paths are redacted in the public CLI envelope.
- Remote replay provenance additionally records Python/OS/pip-freeze and
  clears PYTHONPATH; all runtime facts are computed at run time.
- Audit contract fixtures and negative tests are updated to the new manifest
  and CLI envelope semantics. No private content is added.
- OVC-07 external anchor independence: `tools/verify_external_anchor.py`
  verifies a verifier-supplied anchor from outside the archive, requires all
  nine R07-02 bindings (including publisher identity and ISO-8601 time proof),
  and never turns a self-declared archive-internal anchor into a trusted one.
  Negative tests cover anchor substitution, archive substitution, publisher
  forgery, time-proof forgery and missing bindings. `pip freeze` output in the
  remote replay workflow is filtered through a public package allowlist to
  avoid leaking private dependency names or internal paths.

## 1.2.8 — 2026-12-20 (independent audit & evidence assurance)
- Feature freeze: no new analysis algorithm and no new OVE module.
- Audit toolkit `oceanverify/audit.py`: R6-01 signature terminology; R6-02
  evidence-chain linkage (replay record digest, envelope payload digest,
  manifest entry, source commit, engine version); R6-03 CLI envelope
  consistency; R6-04 remote tarball replay provenance; R6-05 capability and
  version consistency. Statuses are computed: `AUDIT_PASS`, `AUDIT_FAIL` or
  `NOT_AVAILABLE`; missing files never yield a pass.
- `audit_evidence_chain(...)`: `COMPLETE` / `INCOMPLETE` / `MISMATCH` with link
  flags and findings such as `REPLAY_RECORD_MODIFIED`, `CROSS_VERSION_LINK`,
  `MISSING_MANIFEST_ENTRY` and `SIGNATURE_NOT_VERIFIED`. A replay match still
  never produces an engineering PASS.
- Uniform CLI JSON envelope for every subcommand: `cli_schema_version`,
  `command`, `ok`, `exit_code`, `error_class`, `error_detail`, `missing`,
  `result`. Exit codes 0 ok, 1 domain status not ok, 2 contract/input/usage
  error, 3 audit incomplete. New `audit` subcommand.
- Remote replay: exact-commit tarball with recorded SHA-256, clean extraction,
  no repo checkout or dependency cache, import-origin guard, and the public
  audit executed inside the extracted tree.
- Boundary statements for OVE-14 (method-layer record only, not real
  engineering uncertainty), OVE-15 (numeric convergence is not physical
  correctness or structural safety), OVE-16 (comparison result never selects a
  correct model; undisclosed shared inputs forbid an independence claim) and
  OVE-18 (source_commit/checked_at are declared snapshots; unreviewed logs are
  not displayed).
- `registry/capabilities.json` and `standards/public-audit.md` added.
- Tests: `tests/test_v128_audit.py` adds cross-module negative tests for
  invalid signatures, tampered replay records, private fields, missing sources,
  cross-version evidence and CLI envelope consistency.

## 1.2.7 — 2026-12-20 (integration, CLI and release assurance)
- OVE-13/OVE-17 integration: `oceanverify/integration.py` binds a replay record
  to a signature envelope; replay record digest and signature are verified
  together. Failed signature verification withholds trusted-evidence display
  (`trust_status=WITHHELD`); a replay MATCH never becomes a PASS.
- CLI: new JSON subcommands `replay`, `verify-signature`, `uncertainty`,
  `convergence`, `cross-validate`, `dashboard-validate` and `manifest`; errors
  return structured JSON and a non-zero status. Existing `validate` and
  `demo-run` are unchanged.
- CI: `.github/workflows/remote-replay.yml` downloads the pushed commit's
  tarball and runs pytest, the public gate and the version check from the
  extracted archive.
- P2: `oceanverify/manifest.py` provides a metadata-only evidence manifest
  linking six modules by module id, record id, digest and source commit.
- Tests: `tests/test_v127_integration.py` covers signature failure withholding,
  tampered replay record, private-field dashboard rejection, missing source
  fields, version mixing, manifest checks and CLI JSON subcommands.

## 1.2.6 — 2026-12-20 (analysis layers & dashboard whitelist)
- OVE-14: `oceanverify/uncertainty/` adds a public uncertainty analysis record
  contract, an adapter-driven analyzer and a whitelisted report. Undeclared
  correlation returns NOT_EVALUATED; empty assumptions and forbidden fields are
  rejected; only whitelisted summary keys reach a public report.
- OVE-15: `oceanverify/convergence/` adds a public convergence study contract,
  a deterministic observable-difference-ratio comparator and a classifier over
  CONVERGED, NOT_CONVERGED, INSUFFICIENT_DATA, INCOMPARABLE and NOT_EVALUATED,
  plus a whitelisted report. Numerical convergence is not physical validity.
- OVE-16: `oceanverify/cross_validation/` compares only model references,
  versions, public output digests and result classes. Independence is never
  assumed; shared sources must be disclosed; agreement does not establish
  correctness and disagreement does not select a model.
- OVE-18: `oceanverify/dashboard.py` builds a record with exactly the fourteen
  whitelisted public fields, drops unknown keys, shows NOT_AVAILABLE for missing
  data and excludes private or path-like values.
- Tests: `tests/test_analysis_layers.py` covers positive and negative paths for
  all four layers using synthetic fixtures. No project model, engineering
  parameter, grid, time step, solver setting or private result is published.

## 1.2.5 — 2026-12-19 (independent replay & signature envelope)
- OVE-13: `oceanverify/replay/` adds a deterministic replay package contract,
  canonical JSON hashing, an environment-recording runner, an exact /
  selected-field comparator (MATCH, MISMATCH, NOT_COMPARABLE; no tolerance and
  no PASS), and a public replay record that always starts at NOT_REVIEWED.
  Modified inputs, missing environment, adapter exceptions, invalid policies
  and private fields block or reject the replay; no project model is included.
- OVE-17: `oceanverify/signatures/` adds a pluggable signature envelope with
  explicit scheme kind. HMAC-SHA256 is built in and labelled SYMMETRIC_MAC; it
  is not presented as a public-key digital signature. Asymmetric schemes need
  a runtime provider and otherwise verify as BLOCKED. Trust policy checks
  identity, revocation, allowed scheme, key id and asymmetric requirement.
- Tests: `tests/test_replay_signatures.py` covers ten required negative cases
  (modified input, output mismatch, missing environment, adapter exception,
  invalid policy, modified payload, untrusted identity, revoked key, malformed
  envelope, private fields in public report) plus positive paths.
- All changes are general software-rule and interface-contract work; no private
  key, real credential, project model, parameter or control rule is published.

## 1.2.4 — 2026-12-19 (engineering integrity & security hardening)
- OVE-11: public gate G4 now detects GENERIC risk forms only (numeric+unit,
  percentage, angle, long-float, named-parameter assignment,配比/控制律/标定值
  assignment); all project-specific numeric fingerprints removed from the
  public source. Project-specific rules belong in a private rule library and
  are never published. This closes a reverse-leakage channel in the gate.
- OVE-12: link-check workflow now fails on real dead links (404/410) via a
  non-zero exit, classifies transient errors (5xx/timeout/network), and stays a
  health check (schedule + dispatch), not a merge gate.
- OVE-06: single VERSION source + `verify_version.py` CI gate; package,
  README, CHANGELOG and run-manifest versions must agree. The verification
  RECORD schema version stays decoupled (record-format compatibility).
- OVE-09: adapter `public_payload()` now recursively filters nested objects,
  applies per-field schemas, rejects unknown fields, and separates sensitive
  content detection from type checks.
- OVE-10: report renderer filters record fields before output, SHA-256 manifest
  covers all generated report files, and the decision digest is independently
  recomputed.
- OVE-07: `create_run_manifest` outcome parameter marked deprecated; use the
  `compute_outcome()` decision path (PASS is only recordable with a decision).
- CI checkout SHA unified across workflows to a single verified value.
- All changes are software-rule/contract work; no physical model, parameter,
  control law or calibration value added to this public repository.

## 1.2.3 — 2026-12-19 (verification reliability & adapter contract)
- OVE-03: traceability upgraded to a 7-stage directed acyclic graph
  (CLAIM->REQUIREMENT->MODEL->TEST->EVIDENCE->RUN->REVIEW) with duplicate-ID,
  level-skip, backward/self-edge, cycle, orphan, evidence-from-test and
  review-run version-consistency checks.
- OVE-05: `compute_outcome()` is the single verdict entry point; PASS can no
  longer be produced by a caller-supplied string — the run manifest records a
  computed decision but never endorses one.
- OVE-04: public gate adds `selftest()` — every detector must fire on a
  synthetic positive sample, so an empty/broken rule list is BLOCKED, not
  silently green. G1 still scans every file including the gate itself.
- Adapter contract (`oceanverify/adapter.py`, `standards/adapter-contract.md`):
  seven public interface methods + a field whitelist. Public interface only;
  no project model, equation, parameter, control law or calibration value.
  Private models stay in private environments; `public_payload()` drops any
  non-whitelisted field before it can enter a public record.
- Report formats (`oceanverify/report.py`): JSON/CSV/HTML/SHA-256 manifest,
  format layer only — no verdict of its own, no parameters introduced.
- CI actions pinned to SHA verified against official tags. Note: pinning fixes
  the version but does not upgrade the Node runtime; a Node-24 action migration
  is deferred to a separate evaluated version.
- All changes are software-rule/contract work; no physical model, parameter,
  control law or private adapter content added to this public repository.

## 1.2.2 — 2026-12-19 (method-layer hardening)
- OVE-01: PASS requires consistent test statistics (total = passed+failed+blocked,
  passed = total).
- OVE-02: E2/E3/E4/E5 claims require matching evidence kinds (convergence,
  physical-check, directed traceability graph, R3 review).
- OVE-03: traceability validated as a directed stage-ordered chain.
- OVE-04: public gate scans additional text formats and self-checks the
  forbidden character; gate is not exempt.
- OVE-05: registry URL check clarified as string-consistency, not a live probe.
- `create_run_manifest()` no longer defaults to PASS; verdict is mandatory.
- All changes are software-rule hardening; no physical model, parameter,
  control law or private adapter content was added to this public repository.

## 1.2.1 — 2026-12-19 (SINOSHOP implementation layer)
- Repository renamed `oceanverify-engine`; established as the executable
  implementation layer alongside the public policy/site layer.
- Public registry now carries only `PUBLIC_VERIFIABLE_ONLY` fields with four
  project entries, public entries and measured counts sourced verbatim from the
  public policy-layer registry; removed internal development-status fields.
- Added `gate_public.py` public-layer gate and wired it into CI.
- README documents public boundary, project provenance and out-of-scope content.

## 1.2.0 — 2026-12-19
- Establishes separate E1–E5 and P1–P5 axes.
- Separates execution state from outcome.
- Defines five independent status dimensions.
- Adds Claim–Requirement–Model–Test–Evidence–Run–Review traceability.
- Adds R1/R2/R3 independent review roles.
- Adds hash verification, schema validation and release gates.
- Adds change-impact and stale-evidence rules.
- Provides Python reference implementation and CI tests.

## 1.1.0
- Prior public standard baseline; migrate records using an explicit project plan.
