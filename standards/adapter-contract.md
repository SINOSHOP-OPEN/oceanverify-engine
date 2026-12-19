# Adapter Contract — V1.2.3

Public interface specification for engineering-model adapters. This document
defines *boundaries and field shapes only*. It contains no project model, no
physical equation, no material/geometry value, no control law and no calibration
constant. All protected implementation stays in private environments.

## 1. Seven-method public contract

| Method | Purpose | Returns |
|---|---|---|
| `validate_inputs(inputs)` | input completeness | list of errors (empty = valid) |
| `model_identity()` | model version and provenance | public id/version/digest |
| `execute(inputs)` | run the private model | public outputs only |
| `validate_outputs(outputs)` | output integrity | list of errors |
| `export_evidence(outputs)` | evidence descriptors | path / sha256 / size / media_type |
| `reproduce(inputs, outputs)` | independent recomputation | reproducibility digest |
| `get_scope()` | declared applicability | e_level / p_level / limits / conditions |

Reference implementation of the *shape*: `oceanverify/adapter.py`
(`VerificationAdapter` Protocol + `public_payload` whitelist).

## 2. Private access channel — engine input whitelist

The public engine consumes **only** these fields from any adapter. Anything
else is dropped by `public_payload()` before it can enter a public record:

- `model_id` — opaque public identifier (no geometry)
- `model_version` — version label
- `source_commit` — private repo commit reference
- `verification_requirements` — requirement IDs
- `test_results` — pass/fail counts
- `evidence_digests` — SHA-256 digests
- `sha256` — record digest
- `public_conclusion` — public verdict only

## 3. Boundary rule

1. Public engine performs generic verification only; it never imports or
   executes a project's core model.
2. A PASS verdict is produced solely by `compute_outcome()`, never by a caller
   string. The run manifest records the verdict; it does not endorse it.
3. Any verification result must be independently recomputable in a separate
   environment via `reproduce()` plus evidence SHA-256.

## 4. Non-goals (explicitly excluded from the public layer)

- Physical equations of any named project
- Material composition, geometry, control law, calibration constants
- Internal configuration, protected implementation detail
- Any dimensioned engineering parameter of the three core technologies
