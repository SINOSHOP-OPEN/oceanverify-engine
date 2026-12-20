# Changelog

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

- Public gate: the cross-repository risk rule contract is now anchored. The expected
  canonical digest of the contract and the digest of the shared fixture corpus are
  embedded in `gate_public.py`, the contract is parsed with duplicate-key and BOM
  rejection, and the generic risk-form detector plus the implementation-layer pattern
  detector now also scan the gate and tool sources (self-test sample lines excepted).
- Angle detection no longer requires a following word character; the previous form
  silently missed a degree marker at the end of a line or before punctuation.
- Shared behaviour coverage: `tests/contract-fixtures/` with `expected-results.json`,
  `tools/contract_conformance.py` (result digest must match the anchored value) and
  `tools/verify_contract_mirror.py` (byte-identical copies across repositories).
- CI runs the conformance check and the mirror check; the remote tarball replay runs
  the conformance check inside the extracted tree.

- Contract version governance: `standards/public-risk-rule-contract.lock.json` records
  the canonical source repository, commit and path; `tools/verify_contract_version.py`
  checks version monotonicity, lock digest, canonical-source byte identity and the
  baseline comparison independently of the gate anchors.
- Contract negative tests: `tools/contract_negative_tests.py` requires fifteen
  mutations to be refused.
- Cross-repository differential report: `reports/contract_conformance.json` records
  contract version, contract digest, corpus digest, detected categories per case id
  and the result digest, never the fixture text.

- Anti-bypass contract governance: immutable trusted baseline lock, verification-tool
  integrity manifest anchored in gate sources, machine-checkable change classes linked
  to the behaviour result digest, and required-check coverage enforcement.
- Conformance evidence split into a byte-identical shared payload and a per-repository
  execution attestation; comparison now checks corpus identity, every case outcome and
  canonical digests separately.
- Fixture baseline lock with published history plus a deterministic mutation corpus
  of 456 cases covering whitespace, newline, case, comments, context boundaries,
  strings and token order.
- Third-party release replay from a fixed commit archive in a clean directory; status
  is MATCH, MISMATCH, INDETERMINATE or BLOCKED.
- Script declaration initialisers are now exempted from the generic detector while
  named-parameter assignments inside loop bodies remain detectable.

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
