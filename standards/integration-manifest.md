# Integration and Evidence Manifest Contract (V1.2.7)

This release adds no new analysis algorithm. It closes the loop between the
public method modules by binding results through explicit IDs and digests.

## Signed replay evidence bundle

`oceanverify/integration.py` binds an OVE-13 replay record to an OVE-17
signature envelope.

- `sign_replay_record(record, provider=..., identity=..., key_id=...)` signs the
  canonical JSON bytes of a validated public replay record and returns a bundle:
  `bundle_type`, `schema_version`, `replay_record`, `replay_record_digest`,
  `signature_envelope`, `review_status`.
- `validate_signed_replay_bundle(bundle)` verifies structure, private-field
  exclusion, record contract, envelope contract and that the envelope
  `payload_digest` equals `replay_record_digest`.
- `verify_signed_replay_bundle(bundle, public_key, trust_policy=...)` checks the
  record digest, then verifies the signature over the record payload. If the
  record was modified, the digest does not match. If the signature is invalid,
  rejected or blocked, the result withholds trusted-evidence display:
  `trust_status=WITHHELD`, `evidence_trust_display=NOT_TRUSTED`. Only a valid
  signature yields `trust_status=SIGNATURE_VALID` with
  `evidence_trust_display=SOFTWARE_EVIDENCE_ONLY`.
- `summarize_replay_outcome(record)` returns `REPLAY_MATCH`, `REPLAY_MISMATCH`,
  `REPLAY_BLOCKED` or `NOT_COMPARABLE`. A replay match never becomes an
  engineering PASS; every bundle result sets `replay_match_produces_pass=false`
  and `review_status=NOT_REVIEWED`.

## CLI subcommands

Every subcommand prints exactly one JSON envelope with the keys
`cli_schema_version`, `command`, `ok`, `exit_code`, `error_class`,
`error_detail`, `missing` and `result`. Errors never masquerade as success:
`ok` is true only when `exit_code` is 0, and the process exit code equals the
`exit_code` field.

| Exit code | Meaning |
|---|---|
| 0 | command completed with an ok domain status |
| 1 | domain status not ok (`INVALID` signature, `BLOCKED` replay, validation errors, failed audit) |
| 2 | contract, input or usage error (`CONTRACT_ERROR`, `INPUT_UNAVAILABLE`, `USAGE_ERROR`, `INTERNAL_ERROR`) |
| 3 | audit incomplete: no failed check but at least one check `NOT_AVAILABLE` |

| Command | Purpose |
|---|---|
| `replay --package PKG [--adapter module:fn] [--environment ENV] [--policy POLICY]` | run a replay package and print result, comparison and record |
| `verify-signature --envelope ENV --key-hex HEX [--payload FILE] [--policy POLICY]` | verify a signature envelope |
| `uncertainty --record REC [--adapter module:fn]` | run public uncertainty analysis and report |
| `convergence --record REC --results RESULTS --policy POLICY` | compare declared levels and report |
| `cross-validate --record REC --model-a A --model-b B` | compare public model summaries and report |
| `dashboard-validate --readings READINGS` | build and validate a dashboard whitelist record |
| `manifest --entries ENTRIES` | build an evidence manifest |
| `audit [--root DIR] [--output FILE]` | run the R6-01..R6-05 public audit checks and print the report |

`validate` and `demo-run` use the same envelope as all other subcommands.
Classification results such as `NOT_CONVERGED` or `DISAGREE` are comparison
outcomes, not command errors, and are returned with exit code 0.

## Evidence manifest

`oceanverify/manifest.py` links the six public modules by metadata only:
`schema_version`, `engine_version`, `entries` and `review_status`. Each entry
has exactly `module_id` (`OVE-13`, `OVE-17`, `OVE-14`, `OVE-15`, `OVE-16` or
`OVE-18`), `record_id`, `record_digest`, `source_commit` and `review_status`.
Duplicate record ids, private fields and any status other than `NOT_REVIEWED`
are rejected. No module payload or private content is duplicated.

## Remote tarball replay

`.github/workflows/remote-replay.yml` downloads the archive of the pushed
commit, installs the package from the extracted tree and runs pytest,
`gate_public.py` and `verify_version.py` there, independent of the workspace
checkout.
