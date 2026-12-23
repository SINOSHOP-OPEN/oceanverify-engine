# OVC-11C acceptance checklist (external adoption and independent reproduction)

OVC-11C concerns the external adoption entry and the independent reproduction
loop. It is closed only by external facts, never by records produced inside
the project. The five conditions below are necessary, and they must form a
traceable chain.

| ID | Acceptance condition | Evidence source |
|---|---|---|
| C1 | An external participant independently obtains the release anchor | The external participant |
| C2 | The external participant independently verifies the signature and the transparency-log binding from the public proof | Public proof and the participant's own digest recomputation |
| C3 | The external participant independently obtains and verifies the reproduction package | The participant's own environment |
| C4 | A reproduction is actually completed and the raw execution record is retained | Execution log of the participant |
| C5 | The real external record is formally filed | Issue + pull request, with the index updated |

## One master record, multiple non-overwriting supplements (OVC-15 / A5)

A participant is not required to gather every piece of evidence in one
submission. The record structure is **one master record plus multiple
non-overwriting evidence supplements**:

- The **master record** identifies the participant, the reproduction target,
  the source anchor, the project relationship and the execution environment.
- Each **supplement** carries one or more of C1–C5, cites the master record
  identifier, and carries its own digest and submission time.
- The **final external adoption record** summarizes references, digests,
  submission times and the resulting four-state judgement for each condition.

Example staged sequence: first C1 and C2, then C3, then C4, then C5. Every
supplement must reference the original master record. If an error is found,
the old record is retained and a new correction record is added that cites
it. Nothing is overwritten in place.

The master record carries these logical fields (templates in `templates/`):

| Field | Meaning |
|---|---|
| `reproduction_record_id` | Identifier of the master record |
| `reproduction_target_anchor` | Digest of the external anchor being reproduced |
| `participant_identity_reference` | Stable public identifier of the responsible human participant |
| `identity_verification_scope` | `SELF_DECLARED`, `PUBLIC_PROFILE_CORROBORATED`, `ORGANIZATION_CONFIRMED` or `NOT_INDEPENDENTLY_VERIFIED` |
| `evidence_references` | List of supplement identifiers and digests (empty at start) |
| `source_commit` | Complete source commit of the published archive |
| `record_status` | `OPEN`, `SUPPLEMENTED`, `CLOSED` or `CORRECTED`, never an endorsement |

These are declared public logical fields, not an implementation of a new
engine feature. The maintainer's six independence review items R1–R6 are
recorded separately from the participant's self-declaration.

## Traceability

Each step must reference the identifier and digest of the step before it:

`C1 (anchor digest)` → `C2 (log entry and signature check)` →
`C3 (package digest)` → `C4 (execution log and raw digests)` →
`C5 (filed record digest and index entry)`.

A chain with a missing link is not closed. A failed or blocked step is recorded
as `MISMATCH`, `INDETERMINATE` or `BLOCKED` under the four-state vocabulary;
it is never omitted to make the milestone appear complete. The first genuine
P4 record can serve as the first external adoption evidence for OVC-11C.

## Scope boundary

Meeting C1–C5 supports acceptance of the external adoption entry and the
independent reproduction loop only. It does **not** justify any of the
following verdicts:

```
GLOBAL_LOG_CONSISTENCY=MATCH
PRESERVATION_COMPLETENESS=MATCH
TRUST_VERIFICATION_STATUS=MATCH
ENGINEERING_VALIDITY=MATCH
```

Those are distinct evidence targets with their own requirements. When an
external proof cannot be obtained, the state remains `INDETERMINATE` rather
than being waived to close a milestone. The overall assurance status stays
`INDETERMINATE`, and the fixed fields remain `NOT_JUDGED` / `NOT_REVIEWED`.
