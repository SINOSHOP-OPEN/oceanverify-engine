# OVC-11C acceptance checklist (external adoption and independent reproduction)

OVC-11C concerns the external adoption entry and the independent reproduction
loop. It is closed only by external facts, never by records produced inside the
project. The five conditions below are necessary, and they must form a
traceable chain.

| ID | Acceptance condition | Evidence source |
|---|---|---|
| C1 | An external participant independently obtains the release anchor | The external participant |
| C2 | The external participant independently verifies the signature and the transparency-log binding from the public proof | Public proof and the participant's own digest recomputation |
| C3 | The external participant independently obtains and verifies the reproduction package | The participant's own environment |
| C4 | A reproduction is actually completed and the raw execution record is retained | Execution log of the participant |
| C5 | The real external record is formally filed | Issue + pull request, with the index updated |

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
