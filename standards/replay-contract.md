# Independent Replay Contract (OVE-13, V1.2.5)

This document defines the public interface for independent replay of declared
public outputs. It contains no project model, no parameter, no control rule and
no private execution environment.

## Replay package

A public replay package is a JSON object with exactly these fields:

| Field | Meaning |
|---|---|
| `schema_version` | package format version, currently `1.0` |
| `package_id` | public identifier of the package |
| `project_id` | project identifier (public registry id) |
| `source_commit` | public source revision being replayed |
| `engine_version` | engine release that defines the package format |
| `inputs` | public input object |
| `input_digest` | SHA-256 of the canonical JSON bytes of `inputs` |
| `expected_outputs` | public expected output object |
| `expected_output_digest` | SHA-256 of the canonical JSON bytes of `expected_outputs` |
| `verification_scope` | declared scope, e.g. `PUBLIC_METHOD_REPLAY` |

Both digests are recomputed during validation. A package whose declared digest
does not equal the digest of its actual content is rejected before any adapter
runs. Private-looking field names (`private_*`, `internal_*`, `secret_*`,
underscore-prefixed keys and a fixed list of private names) cause rejection.

## Replay execution

`execute_replay(adapter, package, environment)` runs the caller-supplied public
adapter with a deep copy of `inputs`. The environment must contain non-empty
`runtime` and `platform` strings; `capture_environment()` produces a
privacy-free descriptor (runtime, platform, engine version).

Results:

| `replay_status` | When | `adapter_invoked` |
|---|---|---|
| `COMPLETED` | adapter returned a canonical public object | true |
| `BLOCKED` | environment missing, package invalid, input digest mismatch, adapter absent or raised, output not an object, output not canonical, or output contains a private field | depends on stage |

A `BLOCKED` result carries no outputs and an empty `output_digest`. An adapter
exception is recorded by class name only. A blocked replay must not be reported
as matching.

## Comparison

`compare_exact(original, replayed)` and
`compare_with_policy(original, replayed, policy)` return:

- `MATCH` — canonical bytes of the compared object(s) are identical;
- `MISMATCH` — comparable and different, with `differing_keys`;
- `NOT_COMPARABLE` — comparison is not defined (non-object outputs, missing
  declared fields, non-canonical values).

Policy format: `policy_version` `1.0`, `mode` `EXACT` or `SELECTED_FIELDS`, and
`fields` for selected-field mode. Any tolerance key, unknown mode or unknown key
is rejected. The comparison result is never a PASS and never a physical verdict.

## Public replay record

`create_replay_record(package, execution, comparison)` produces a public record
with `record_type=INDEPENDENT_REPLAY`, `review_status=NOT_REVIEWED`,
`signature_status=NOT_SIGNED`, `verification_scope=PUBLIC_METHOD_REPLAY` and a
non-empty limitations list. Validation rejects private fields, any `outcome`
field, self-declared review status, and a blocked execution claiming a
comparable result. A review conclusion requires a separate independent reviewer
record. Replay agreement shows reproducibility of declared public outputs in
the stated environment only; it does not establish physical validity,
structural safety or regulatory compliance.
