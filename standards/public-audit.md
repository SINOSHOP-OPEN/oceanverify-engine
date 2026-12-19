# Public Audit and Evidence Assurance (V1.2.8)

V1.2.8 freezes the feature set and adds no new analysis algorithm. It adds
reproducible audit checks (`oceanverify/audit.py`, CLI `audit`) so a third
party can re-execute the same evidence-assurance review over the public tree.

The audit is executed by repository scripts. It is repeatable by any third
party, but it is not a third-party audit opinion, not a certification and not
an engineering PASS. Every report carries `review_status=NOT_REVIEWED`.

## Checks

| ID | Scope |
|---|---|
| R6-01 | Signature terminology: `HMAC-SHA256` maps to `SYMMETRIC_MAC`, the built-in provider declares `kind=SYMMETRIC_MAC`, and scanned public text never calls HMAC a digital signature without negation. |
| R6-02 | Evidence-chain linkage: replay record digest, envelope `payload_digest`, manifest entry digest and source commit, engine version and signature verification status are checked together; mixed versions or commits are reported as `CROSS_VERSION_LINK` instead of being linked silently. |
| R6-03 | CLI contract: a synthetic fixture matrix runs every analysis subcommand plus domain-negative, contract-error and missing-input cases and checks the JSON envelope keys, error class, exit code and `ok`/exit consistency. |
| R6-04 | Remote replay provenance: the workflow downloads the tarball of the exact pushed commit, records its SHA-256, extracts into a clean directory, requires `working-directory: remote`, forbids workspace checkout and dependency caches, and runs pytest, the public gate, the version gate and the public audit inside the extracted tree. |
| R6-05 | Capability and version consistency: the six entries of `registry/capabilities.json` match the files present in the tree, and `VERSION`, `pyproject.toml`, `oceanverify/__init__.py`, the CHANGELOG top entry and README agree. |

Check statuses are `AUDIT_PASS`, `AUDIT_FAIL` or `NOT_AVAILABLE`, computed at
run time. A missing required file yields `NOT_AVAILABLE`, never `AUDIT_PASS`.
The aggregate report sets `ok=true` only when no check failed and none is
`NOT_AVAILABLE`.

## Evidence-chain audit

`audit_evidence_chain(bundle, manifest, public_key=..., trust_policy=...)`
returns `chain_status` of `COMPLETE`, `INCOMPLETE` or `MISMATCH` together with
boolean link flags and findings:

- `MISMATCH`: bundle or manifest invalid, or the replay record digest no longer
  matches the recorded `replay_record_digest` (`REPLAY_RECORD_MODIFIED`).
- `INCOMPLETE`: missing manifest entry (`MISSING_MANIFEST_ENTRY`), version or
  source-commit mismatch (`CROSS_VERSION_LINK`), signature not verified,
  withheld trust (`trust_status=WITHHELD`, `evidence_trust_display=NOT_TRUSTED`)
  or no public key supplied.
- `COMPLETE`: all recorded links agree and the signature verified under the
  supplied key and policy.

`chain_status=COMPLETE` confirms record linkage only. Every result keeps
`replay_match_produces_pass=false`; a replay `MATCH` never becomes an
engineering PASS.

## Audit report

`python -m oceanverify.cli audit --root . --output audit_v1.2.8.json` writes the
generated report. The report records the five checks, their evidence digests,
the boundary statement and the limitations. It contains no private key, model,
parameter or internal workflow state, and its `ok` field means only that the
listed software checks executed and passed.

## Boundary

An audit check result is not evidence of physical validity, structural safety
or regulatory compliance. CI success means the software build and test steps
completed; it is never an engineering verification pass.
