# OceanVerify Engine — Engineering Verification Framework

A deployable, executable reference implementation for traceable engineering
verification. It provides a versioned standard, machine-readable records, a
Python verification engine, traceability checks, SHA-256 evidence manifests,
tests, and GitHub Actions.

This repository is the **implementation layer** of the SINOSHOP OceanVerify
system. It is complementary to the制度层 / policy layer at
`SINOSHOP-OPEN/oceanverify` (the public engineering-verification site). The two
share the same method axioms (E1–E5 / P1–P5, five status fields, PASS-by-script,
full traceability) but serve different roles: this repo runs, the other declares
and publishes.

> Important boundary: a passing software test is not proof of physical validity,
> structural safety, regulatory compliance, or fitness for service. E1–E5 and P1–P5
> are separate dimensions. The example project is a software demonstration only.
> No physical model is attached. Implementation-layer parameters, material
> formulations, control laws and calibration values are out of scope for this
> public repository and are never published here.

## Documentation

| Topic | Resource |
|---|---|
| Verification policy (制度层) | [OceanVerify](https://sinoshop.org/oceanverify/) |
| Public method case | [BEIDOU7](https://open.sinoshop.org/beidou7-opensource/) |
| Verification standards | [standards/](standards/) |
| Machine-readable schemas | [schemas/](schemas/) |
| Python engine & CLI | [oceanverify/](oceanverify/) |
| Adapter contract | [standards/adapter-contract.md](standards/adapter-contract.md) |
| Independent replay contract | [standards/replay-contract.md](standards/replay-contract.md) |
| Signature envelope contract | [standards/signature-envelope.md](standards/signature-envelope.md) |
| Analysis layers contract | [standards/analysis-layers.md](standards/analysis-layers.md) |
| Uncertainty analysis | [oceanverify/uncertainty/](oceanverify/uncertainty/) |
| Convergence study | [oceanverify/convergence/](oceanverify/convergence/) |
| Cross-model validation | [oceanverify/cross_validation/](oceanverify/cross_validation/) |
| Dashboard whitelist | [oceanverify/dashboard.py](oceanverify/dashboard.py) |
| Integration & manifest contract | [standards/integration-manifest.md](standards/integration-manifest.md) |
| Public audit & evidence assurance (V1.2.8) | [standards/public-audit.md](standards/public-audit.md) |
| Cross-repo risk rule contract | [standards/public-risk-rule-contract.json](standards/public-risk-rule-contract.json) |
| Shared conformance corpus | [tests/contract-fixtures/](tests/contract-fixtures/) |
| Conformance and mirror tools | [tools/](tools/) |
| Capability registry (six public modules) | [registry/capabilities.json](registry/capabilities.json) |
| Replay engine | [oceanverify/replay/](oceanverify/replay/) |
| Signature envelope layer | [oceanverify/signatures/](oceanverify/signatures/) |
| Project registry | [registry/projects.json](registry/projects.json) |
| Release history | [standards/CHANGELOG.md](standards/CHANGELOG.md) |

## Version and Compatibility

OceanVerify uses separate version identifiers for four different purposes:

- **Engine release** — the Python package version (`VERSION` / `pyproject.toml`);
- **Normative standard** — the verification standard revision the record follows;
- **Machine-readable schema** — the record format version;
- **Source-code commit** — the Git revision that produced a record.

These identifiers serve different purposes. Compatibility is determined by the
published compatibility rules, not by matching version numbers: an older record
schema can still be read by a newer engine. Every verification record must
identify the engine version, applicable standard, schema version and source
revision. Details: [standards/version-compatibility.md](standards/version-compatibility.md).

## Requirements

- Python 3.11+
- Runtime: Python standard library only
- Development/test: `pytest`, `jsonschema`

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
python -m oceanverify.cli validate examples/demo/verification.json
python -m oceanverify.cli demo-run --output build/demo-run
```

## Repository layout

```text
standards/       normative V1.2 standard and lifecycle rules
schemas/         JSON Schemas for verification, run and review records
oceanverify/     reusable Python engine and CLI
registry/        project, claim and requirement registries
examples/demo/   deliberately limited software-only example
tests/           automated unit and negative-case tests
.github/         CI and release gate
```

## Core concepts

- **Execution state**: NOT_RUN, QUEUED, RUNNING, COMPLETED.
- **Outcome**: PASS, FAIL, BLOCKED, REVIEW_REQUIRED, NOT_APPLICABLE.
- **E axis**: engineering verification maturity (E1–E5).
- **P axis**: evidence maturity (P1–P5).
- E and P must never be added, averaged, or collapsed into a single score.
- `PASS` is an outcome generated only after required checks succeed.
- `BLOCKED` means the declared verification cannot validly be evaluated.
- An independent review is a separate record and is never inferred from author tests.

## Suggested project integration

Each project adapter should provide:
1. immutable input/configuration snapshot;
2. model and source version identifiers;
3. declared claim, requirement and test IDs;
4. execution results and logs;
5. output artifact paths;
6. applicable engineering scope and limits.

Do not share control variables or physical assumptions between projects merely
because they use the same verification interface.

## Reproducibility and release

Run `pytest`, validate all records, create a run manifest, and verify hashes.
GitHub Actions runs these checks on pull requests and pushes. Production releases
should additionally require an authorized independent review and a signed tag.
The workflow in this starter package does not itself certify a project.

## Registered projects (public-verifiable facts only)

The framework ships with public registry entries for four SINOSHOP engineering
projects. All names, entry URLs and measurement figures below are reproduced
verbatim from the public policy-layer registry; they are **publicly verifiable
facts**, not engineering conclusions:

| ID | Public entry | Verifiable record |
|---|---|---|
| BEIDOU7 | `open.sinoshop.org/beidou7-opensource/` | 19,720 judgment-matrix rows (boolean-logic replay) |
| SINOSFT | `github.com/SINOSHOP-OPEN/sinosft` | 512 assertions (15 scripts, exit code 0) |
| SINOTIDE | `github.com/SINOSHOP-OPEN/SinoTide` | 35 hydraulic / energy assertions |
| SINOPORT | `github.com/SINOSHOP-OPEN/SinoPORT` | 361 is a manifest claim, not counted as measured |

The registry records only `PUBLIC_VERIFIABLE_ONLY` fields. It carries no internal
development status and no implementation-layer parameters. A manifest claim that
disagrees with a measured count is labelled as unverified and excluded from the
measured total.

Evidence nature differs per project and must not be conflated:

| Project | Evidence nature | Physical validation |
|---|---|---|
| BEIDOU7 | method-layer boolean replay over judgment-matrix rows (not a physical field simulation) | not established by this case |
| SINOSFT | program verification (assertion/script replay) | not established by these assertions |
| SINOTIDE | program verification (hydraulic / energy assertions) | not established by these assertions |
| SINOPORT | manifest claim only — not measured, not counted in measured totals | not established |

## Independent verification contributions

External engineers and reviewers are welcome to:

1. reproduce published software tests;
2. verify public evidence hashes;
3. review the declared verification scope;
4. report inconsistencies and failed cases;
5. submit independently reproduced results.

Submitted results are not automatically classified as independent reviews. The
E-axis maturity and P-axis evidence maturity remain separate and are never
combined.

## Release Integrity

| Item | Authoritative source |
|---|---|
| Engine Version | `VERSION` (package metadata) |
| Source Revision | Git commit on `main` |
| Release | GitHub Releases / tags |
| CI | GitHub Actions run for the corresponding commit |
| Tests | commit-specific CI run log / verification record |
| Traceability | `oceanverify/traceability.py` stage definitions |
| Evidence Hashes | public files and their SHA-256 digests |
| Compatibility | [standards/version-compatibility.md](standards/version-compatibility.md) |

These entries link to the original records. The engine does not independently
certify engineering correctness, and a passing software test is not proof of
physical validity, structural safety or regulatory compliance.

## Public boundary and out-of-scope content

- Implementation-layer parameters, material formulations, control laws and
  calibration values are never published in this repository.
- This engine verifies software process and traceability; it does not validate
  physical models, structural safety or regulatory compliance.
- A `PASS` produced here is scoped to code, configuration, declared inputs and
  evidence hashes. It is not an engineering acceptance certificate.
- Names of core technologies may appear as qualitative identifiers only;
  their implementation mechanisms are not described.

## Provenance

- Framework baseline: OceanVerify V1.2 reference implementation (MIT).
- Public fact source: `SINOSHOP-OPEN/oceanverify` V2.2 public registry.
- Ownership and contributor attribution are governed by the SINOSHOP open
  collaboration agreement; original authors retain their IP.

## V1.2.2 hardening (method layer only)

The following checks were tightened from an external engineering review. All are
software-rule improvements; no physical model, parameter or control law was added.

- **OVE-01** PASS now requires a consistent test summary
  (`total = passed + failed + blocked` and `passed = total`).
- **OVE-02** E2/E3/E4/E5 claims now require the corresponding evidence kind
  (convergence, physical-check, directed traceability graph, R3 review).
- **OVE-03** Traceability is validated as a directed chain
  (claim → requirement → model → test → evidence), not mere ID presence.
- **OVE-04** The public gate scans more text formats and checks itself for the
  forbidden character; the gate is not exempt from that one rule.
- **OVE-05** The registry URL check is a string-consistency check only; live
  network reachability is a separate workflow and is not implied by the gate.

`create_run_manifest()` no longer has an implicit PASS default — the verdict must
be passed in explicitly by the caller that ran the full gate.

## V1.2.9 — release integrity anchors & trust-root separation

No new analysis algorithm and no new OVE module. This release makes the
published evidence chain auditable against an external trust root.

- **Manifest trust root** (`oceanverify/manifest.py`, schema 1.1): each evidence
  manifest records `source_repository`, a full 40-hex `source_commit` and
  `trust_policy_version`; every entry also carries a full commit. Cross-version
  or cross-commit links are reported as findings, never silently accepted.
- **Verification class** (`oceanverify/signatures/verifier.py`): HMAC-SHA256
  verifies as `MAC_VERIFIED` (symmetric MAC only); asymmetric schemes verify as
  `SIGNATURE_VERIFIED` only when a provider is available. A symmetric key is
  never described as establishing a public-key identity.
- **Separated audit status** (`oceanverify/audit.py`): `audit_evidence_chain`
  reports `chain_status` (CHAIN_COMPLETE / CHAIN_INCOMPLETE / CHAIN_MISMATCH),
  `integrity_status`, `trust_verification_status` and
  `engineering_validity=NOT_JUDGED`. A replay MATCH is still not an engineering
  PASS.
- **OVC-07 audit package**: the `audit-package` CLI subcommand builds a
  read-only third-party package containing a per-file SHA-256 manifest, an
  aggregate tree digest, the public audit result and external anchors
  (`source_commit`, `tarball_sha256`) declared by the verifier. Local paths in
  the public CLI envelope are redacted.
- **Runtime provenance**: the remote replay workflow records Python version,
  OS, pip freeze and clears PYTHONPATH; all values are computed at run time.
- **External anchor independence**: `tools/verify_external_anchor.py` verifies
  a verifier-supplied anchor from outside the archive, requires all R07-02
  bindings including publisher identity and time proof, and never promotes a
  self-declared archive-internal anchor to a trusted one. `pip freeze` output
  is filtered through a public package allowlist.

OVC-06 bilingual publication integrity and the earlier OVC-07 release-anchor
toolchain remain available unchanged; this release adds trust-root separation
to the engine evidence chain.

> Audit and package results describe software execution and evidence records
> only. They are not a third-party audit opinion, not an engineering PASS and
> not proof of physical validity, structural safety or regulatory compliance.

## V1.2.8 — independent audit & evidence assurance

Feature freeze: this release adds no new analysis algorithm and no new OVE
module. It makes the existing six capabilities auditable and repeatable.

- **Audit toolkit** (`oceanverify/audit.py`): checks R6-01 signature
  terminology (`HMAC-SHA256` stays `SYMMETRIC_MAC`, never described as a
  digital signature), R6-02 evidence-chain linkage (replay record digest,
  envelope payload digest, manifest entry, source commit and engine version),
  R6-03 CLI envelope consistency, R6-04 remote tarball replay provenance and
  R6-05 capability/version consistency. Every status is computed at run time
  (`AUDIT_PASS`, `AUDIT_FAIL` or `NOT_AVAILABLE`); a missing file is never
  reported as a pass.
- **Evidence-chain audit**: `audit_evidence_chain(bundle, manifest, ...)`
  returns `COMPLETE`, `INCOMPLETE` or `MISMATCH` with link flags and findings.
  A replay `MATCH` still never becomes an engineering PASS; a failed or
  withheld signature keeps `evidence_trust_display=NOT_TRUSTED`.
- **Uniform CLI envelope**: every subcommand now prints one JSON object with
  `cli_schema_version`, `command`, `ok`, `exit_code`, `error_class`,
  `error_detail`, `missing` and `result`. Exit codes: 0 ok, 1 domain status not
  ok, 2 contract/input/usage error, 3 audit incomplete. New subcommand:
  `audit --root . --output FILE`.
- **Remote replay hardening** (`.github/workflows/remote-replay.yml`):
  downloads the tarball of the exact pushed commit, records its SHA-256,
  extracts into a clean `remote` directory, asserts no `.git` directory, checks
  the imported package resolves inside the extracted tree, installs with
  `--no-cache-dir`, then runs pytest, the public gate, the version gate and the
  public audit. There is no workspace checkout step and no dependency cache.
- **Capability registry** (`registry/capabilities.json`): the six public
  modules with source path, interface document, test path, verification scope
  and a boundary statement each.
- **Boundary statements**: OVE-14 output is a method-layer record only and
  does not quantify real engineering uncertainty; OVE-15 numeric convergence is
  not model correctness or structural safety; OVE-16 `AGREE`/`DISAGREE` never
  selects a correct model and undisclosed shared sources or assumptions forbid
  an independence claim; OVE-18 `source_commit` and `checked_at` are declared
  snapshots and unreviewed logs are not displayed.
- **Tests**: `tests/test_v128_audit.py` covers the evidence-chain audit,
  tampered records, invalid signatures, cross-version links, missing manifest
  entries, capability/version mismatches, workflow provenance mutations and the
  CLI envelope/exit-code matrix using synthetic fixtures only.

> CI success and an audit `AUDIT_PASS` mean the listed software checks executed
> and passed. They are not an engineering verification pass, not a third-party
> audit opinion, and not evidence of physical validity, structural safety or
> regulatory compliance.

## V1.2.7 — integration, CLI and release assurance

No new analysis algorithm. This release closes the evidence loop across the
public modules.

- **Signed replay bundle** (`oceanverify/integration.py`): a public replay
  record can be signed and verified as one bundle. A modified replay record is
  detected by digest; a failed signature withholds trusted-evidence display
  (`trust_status=WITHHELD`, `evidence_trust_display=NOT_TRUSTED`). A replay
  `MATCH` is labelled `REPLAY_MATCH` and never becomes a PASS.
- **CLI** (`oceanverify/cli.py`): JSON subcommands `replay`,
  `verify-signature`, `uncertainty`, `convergence`, `cross-validate`,
  `dashboard-validate` and `manifest`; failures print a structured JSON error
  with a non-zero exit status.
- **Remote tarball replay** (`.github/workflows/remote-replay.yml`): each push
  downloads the commit archive and runs pytest, the public gate and the version
  check from the extracted tree.
- **Evidence manifest** (`oceanverify/manifest.py`): metadata-only links for
  the six modules (module id, record id, digest, source commit); private content
  is never duplicated and status starts at `NOT_REVIEWED`.

## V1.2.6 — analysis layers & dashboard whitelist

Public method-layer interfaces only. No real project model, engineering
parameter, calibration value, control rule, grid, time step, solver setting or
private result is added.

- **OVE-14 Uncertainty analysis** (`oceanverify/uncertainty/`): record fields
  bind public references, declared assumptions and an explicit correlation
  policy. Undeclared correlation yields `NOT_EVALUATED`; missing assumptions
  and forbidden fields are rejected; adapter output is reduced to whitelisted
  summary keys; reports start at `NOT_REVIEWED`.
- **OVE-15 Convergence study** (`oceanverify/convergence/`): public level
  results are compared by observable difference ratios under an explicit
  threshold and classified as `CONVERGED`, `NOT_CONVERGED`,
  `INSUFFICIENT_DATA`, `INCOMPARABLE` or `NOT_EVALUATED`. Numerical convergence
  is not physical validity.
- **OVE-16 Cross-model validation** (`oceanverify/cross_validation/`): only
  public model references, versions, output digests and result classes are
  compared. Independence is never assumed; shared sources and assumptions must
  be disclosed. Agreement does not establish correctness and disagreement does
  not select a correct model.
- **OVE-18 Dashboard whitelist** (`oceanverify/dashboard.py`): a record has
  exactly fourteen allowed fields; unknown keys are dropped, missing values
  become `NOT_AVAILABLE`, and private or path-like values are excluded.

## V1.2.5 — independent replay & signature envelope

General software-rule and interface-contract work. No private key, project
model, parameter or control rule is added to this repository.

- **OVE-13 Independent replay** (`oceanverify/replay/`): a public replay
  package binds public `inputs` and `expected_outputs` to SHA-256 digests of
  their canonical JSON bytes. `execute_replay(adapter, package, environment)`
  validates the package, requires a recorded environment, invokes a caller
  supplied public adapter and returns a replay result. Modified inputs,
  missing environment and adapter exceptions produce `BLOCKED`; adapter
  exceptions are recorded by class name only. Outputs are compared by
  `compare_exact` or `compare_with_policy` (EXACT or SELECTED_FIELDS) with
  results `MATCH`, `MISMATCH` or `NOT_COMPARABLE`. No tolerance is accepted
  and the comparator never returns PASS. `create_replay_record` builds a
  public record with `review_status=NOT_REVIEWED`, `signature_status=NOT_SIGNED`
  and an explicit limitations list.
- **OVE-17 Signature envelope** (`oceanverify/signatures/`): a generic
  envelope signs the canonical signing body (all fields except `signature`)
  and records `scheme_kind` explicitly. `HMAC-SHA256` is provided by
  `HmacSha256Provider` and labelled `SYMMETRIC_MAC` — a shared-key MAC, not a
  public-key digital signature. Asymmetric schemes require a runtime provider
  and verify as `BLOCKED` when none is available. A trust policy defines
  allowed schemes, trusted identities, revocation of identities or keys and
  an optional asymmetric requirement.
- **Tests**: `tests/test_replay_signatures.py` covers the ten required
  negative cases and positive paths using synthetic software-only fixtures.

> A replay `MATCH` means the declared public outputs are reproducible in the
> stated environment; a signature `VALID` means the signed bytes match the key.
> Neither is proof of physical validity, structural safety or regulatory
> compliance, and neither is an engineering acceptance certificate.

## V1.2.4 — engineering integrity & security hardening

Follow-up review fixes. All software-rule/contract work; no physical model or
parameter added.

- **OVE-11** The public gate detects generic risk *forms* only. Project-specific
  numeric fingerprints were removed from the public source — publishing them
  would leak protected values and allow evasion. Such rules, if needed, stay in
  a private rule library outside this repository.
- **OVE-12** The link-check health workflow now exits non-zero on real dead
  links (404/410) and classifies transient errors; it remains a health check,
  not a merge gate.
- **OVE-06** A single `VERSION` file is the release source of truth;
  `verify_version.py` checks package/README/CHANGELOG/manifest agreement in CI.
  The verification record schema version is intentionally decoupled.
- **OVE-09** Adapter payload filtering is recursive with per-field schemas.
- **OVE-10** Reports filter record fields before output, cover all files in the
  SHA-256 manifest, and independently recompute the decision digest.

## V1.2.3 — verification reliability & adapter contract

Reliability work from a follow-up review of the published V1.2.2. All changes are
software-rule and interface-contract work; no physical model, parameter, control
law or calibration value was added.

- **OVE-03** Traceability is now a 7-stage directed acyclic graph
  (claim → requirement → model → test → evidence → run → independent review)
  with duplicate-ID, level-skip, backward/self-edge, cycle, orphan,
  evidence-from-test and review-run version-consistency checks.
- **OVE-05** `compute_outcome()` is the single verdict entry point. A PASS can no
  longer be produced by a caller-supplied string: the run manifest records a
  computed decision and never endorses one.
- **OVE-04** The public gate runs `selftest()` — every detector must fire on a
  synthetic positive sample, so a broken or empty rule list is BLOCKED instead of
  silently green.
- **Adapter contract** `oceanverify/adapter.py` + `standards/adapter-contract.md`
  define seven public interface methods and a field whitelist. Interface only:
  no project model, equation, parameter or control law. `public_payload()` drops
  any non-whitelisted field before it can enter a public record.
- **Report formats** `oceanverify/report.py` renders JSON/CSV/HTML/SHA-256
  manifests — a format layer only, with no verdict of its own.
- CI actions are pinned to SHA values verified against official tags. Pinning
  fixes the version but does not upgrade the Node runtime; a Node-24 migration
  is deferred to a separately evaluated version.

> A private physics adapter may exist in a controlled environment. Its equations,
> parameters, controller and generated curves are **not** part of this public
> repository. This engine defines only the generic verification interface and
> state semantics that such a private adapter can submit redacted results to.

## Security notes

Never commit credentials, private keys, personal data, export-controlled data,
or restricted engineering models. Hashes establish integrity relative to a
known digest; they do not prove correctness or authorship. Use signed attestations
and protected branches for stronger provenance.

The public-layer risk rule contract is shared with the policy repository. It declares rule
categories and exclusion boundaries only. Category coverage and behaviour coverage are
verified separately: the shared fixture corpus under `tests/contract-fixtures/` decides
behaviour, and both repositories must produce the same result digest on it. The expected
digests of the contract and the corpus are anchored inside the gate source, so any change
to either appears as a gate-source diff.

## Public verification for engineers

- Method and evidence boundary: [docs/public-verification.md](docs/public-verification.md).
- One command: `python tools/verify_public.py`; add `--with-release` for clean-room replay.
- Evidence is split: `reports/release/conformance-payload.json` must be identical in
  both repositories, while `reports/release/execution-attestation.json` records each
  repository's execution identity and must not be byte-identical.
- Trusted baseline: `standards/contract-baseline.lock.json`; tool manifest:
  `standards/verification-tool-manifest.json`; fixture lock and history:
  `tests/contract-fixtures/fixture_baseline.lock.json` and `history/`.
- Missing or unreachable evidence is `INDETERMINATE` / `BLOCKED`, never PASS.

## Third-party independent reproduction

- Guide: [verify/REPRODUCE.md](verify/REPRODUCE.md). Anchor schema:
  [verify/anchor.schema.json](verify/anchor.schema.json).
- One command: `python verify/reproduce.py --anchor /path/to/your-anchor.json`.
- Standard library only: no installation, and no credential is read or sent.
- The anchor must originate from OUTSIDE the archive it describes. An anchor
  stored inside that archive is self-declared and is refused.
- The tool obtains the published archive, checks its digest against your
  anchor, re-runs the public checks inside the extracted copy, re-computes the
  published digests and compares each one with your anchor.
- Statuses are `MATCH` / `MISMATCH` / `INDETERMINATE` / `BLOCKED`. A `MATCH`
  states that the recomputed digests agree with the anchor you supplied; it is
  not an audit opinion, not an engineering validity statement and not a safety
  claim.

## Public publication of the external anchor

- Guide: [verify/ANCHOR_PUBLICATION.md](verify/ANCHOR_PUBLICATION.md). Record
  schema: [verify/anchor-publication.schema.json](verify/anchor-publication.schema.json).
- One command: `python verify/anchor_publication.py --record reports/release/anchor-publication.json`.
- Standard library only: no installation, and no credential is read or sent.
- The anchor bytes are placed at a public carrier that is independent of the
  repository, and the publication is witnessed by a public append only
  transparency log that commits to their digest, carries the publisher
  signature and carries a verifiable time.
- An anchor kept inside the archive it describes is self-declared and is
  refused. The carrier host is refused when it belongs to the repository that
  holds the archive.
- The tree head of an append only log moves as entries are added, so it is
  reported as a note and never as a mismatch. The bindings are the index of
  the entry, the integration time, the identifier of the log and the digest of
  the anchor.
- The private key of the publisher is not published and is not part of the
  verification bundle.
- Statuses are `MATCH` / `MISMATCH` / `INDETERMINATE` / `BLOCKED`. A `MATCH`
  states that the anchor bytes, the log entry, the publisher signature and the
  signatures of the log agree with each other; it is not an audit opinion, not
  an engineering validity statement, not a safety claim and not an attestation
  that the publisher is trustworthy.

## Independent reproduction and long term preservation

- Guide: [verify/ANCHOR_PUBLICATION.md](verify/ANCHOR_PUBLICATION.md). The
  proof bundle of one publication is in
  `reports/release/anchor-publication/`.
- One command: `python verify/anchor_bundle.py --bundle reports/release/anchor-publication --anchor /path/to/external-anchor.json`.
- Standard library only: no installation, and no credential is read or sent.
  The bundle is read without the network.
- The bytes of the anchor stay outside the bundle. They live in the archive
  that the anchor describes, and the reader supplies them.
- The consistency proof is recomputed by the reader and is never read from a
  field of the bundle. A bundle that names a format the reader does not know
  is `BLOCKED`; a consistency proof that cannot be checked is `INDETERMINATE`.
- The monitoring record `reports/release/transparency-monitoring.json` keeps a
  normal append, a log that cannot be reached, a log whose consistency cannot
  be verified and a detected divergence apart. The witness status names the
  operator of every channel, so two channels of one operator are not called
  two witnesses.
- The registry `reports/release/publisher-key-registry.json` records the
  channels of the fingerprints of the keys of the publisher, the handover
  statements of a rotation and the revocations. The trust of the publisher
  stays `NOT_JUDGED`.
