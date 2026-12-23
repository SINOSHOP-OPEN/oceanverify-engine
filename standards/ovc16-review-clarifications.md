# OVC-16 review clarifications (subsequent interpretation)

Status: **Subsequent interpretation / Clarification record**.
Classification: non-archive explanation document, not an original historical
observation, not an anchor amendment, not corrective evidence of a new external
fact. It records the five clarifications required by the round 35 independent
review (OVC-15: principle acceptance) and fixes them as public rules without
changing any already-anchored file.

This document adds no verification algorithm, no OVE module, no new scoring
system, no new verification gate, no new test and no implementation parameter.
Engine V1.2.9 remains frozen. It does not establish engineering validity,
physical safety, regulatory compliance, publisher trust, global log consistency,
independent adoption or long-term preservation completeness.

## 1. Replay execution completeness requires execution evidence (A1)

`REPLAY_EXECUTION_STATUS=MATCH` means only that the replay procedure was
carried out as prescribed. An integer exit code alone is **not** sufficient
proof of complete execution: a program that starts and then crashes can also
return an integer exit code. Before assigning `MATCH`, the recorded execution
evidence must support all four checks:

1. each prescribed command ran in the prescribed order with the prescribed
   arguments;
2. each step terminated normally rather than being interrupted or aborted by
   an unrecorded failure mode;
3. no prescribed step is missing or left unfinished;
4. no execution-protocol error occurred.

When these cannot be established from the retained execution record, the
honest state is `REPLAY_EXECUTION_STATUS=INDETERMINATE`, not `MATCH`.
`REPLAY_EXECUTION_STATUS=BLOCKED` applies when an environment or dependency
condition prevented the procedure from running.

For the archived instance recorded in `reports/release/replay-status-layers.json`,
the retained evidence is the seven command strings, their integer exit codes,
the SHA-256 of the last 500 stdout characters, the started/failed command counts,
the environment-block reason, the observation time and the release commit.
`TEST_COUNT`, `FAILURE_COUNT` and `REASON` are fixed as:

```
TEST_COUNT=null
FAILURE_COUNT=null
REASON=ORIGINAL_STDOUT_NOT_PRESERVED
```

Test totals are never reverse-derived from a pytest exit code and never filled
in from another version's test run. The historical observation
`REPLAY_STATUS=MISMATCH` remains verbatim and is never rewritten.

### Scope separation of the two observations

`REPRODUCTION_RESULT=MATCH` from a cold-start run and
`REPLAY_EXPECTATION_STATUS=MISMATCH` from the archived pytest step are not
contradictory, because they target different execution objects, versions and
declared expectations. Public reports must state the target scope of both
observations so that no reader infers that a cold-start success has removed the
historical archived failure. These are two separate observation types:

| Type | Attribute |
|---|---|
| Historical observation | Original historical record, retained verbatim |
| Subsequent interpretation | Layered explanation added after the fact |
| Corrective evidence | Later evidence that supplements without overwriting |

A later success never deletes an earlier `MISMATCH`. If a later investigation
attributes a historical failure to an environmental factor, it may add an
explanation but never alter the exit code recorded at the time.

## 2. Participant and maintainer responsibilities are separate (A4 / A3)

Two distinct roles carry distinct responsibilities:

| Role | Responsibility |
|---|---|
| External Reproducer | Responsible for the authenticity and completeness of their own submitted execution record, raw output, digests and declarations |
| Project Maintainer | Responsible for the independence review record, index update and the stated limits of that review |

The boundary is explicit:

- the participant is responsible for the execution record they submit;
- the maintainer is responsible for the independence review record;
- the maintainer never edits a participant's original execution result in place;
- an AI assistant may help organize material, but never assumes an independent
  human engineer's responsibility.

The maintainer's review is not third-party independent adoption. Checking
whether evidence is sufficient is a maintainer activity and never becomes an
external adoption verdict. A maintainer may check public-profile information,
but must record the **source**, the **observation timestamp** and the **scope**
of that check. Public profile corroboration is not legal identity
authentication, and `SELF_DECLARED` is never promoted into independent
verification. "No known interest discovered" is not "absence of interest
proven".

The five standardized conflict-of-interest options in `P4_INVITATION.md`
remain unchanged. R1–R6 remain the six maintainer review items; no seventh item
and no new identity-authentication system is introduced.

## 3. Anchor object scope and witness non-inheritance (A6)

Two commit concepts remain semantically independent and are never conflated:

| Field | Meaning | Mutability |
|---|---|---|
| `release_archive_source_commit` | Complete commit whose content tree is the immutable published archive | Immutable |
| `evidence_baseline_commit` | Later commit carrying incremental evidence records | Appendable |

The lifecycle of observable objects is fixed as follows:

| Object | May change | Rule |
|---|---|---|
| Historical release archive | No | Never overwritten |
| Historical source tree manifest | No | Never silently rebuilt |
| New evidence record | Yes | New commit and new digest |
| New publication anchor | Yes | Explicitly binds its own objects |
| Historical witness record | No | Only subsequent evidence may be appended |

Each publication anchor must state, in its own publication record, all five
scope facts: (a) which files it commits to; (b) which source commit it
corresponds to; (c) which evidence belongs to the historical archive;
(d) which evidence belongs to subsequent incremental publication;
(e) whether it has obtained independent witness.

A new evidence anchor **never inherits** the witness attributes of a historical
anchor. The current external anchor
`12537ff1cc8e3943487e5c55a1ff913e73e687bd469326ad57ecb133a06bfdc2`
commits to the 116 files listed in the published-file manifest and corresponds
to `release_archive_source_commit=a13b5f57fcfd00fa416bbb57784c28cd55276da7`;
its preservation and independent-witness states remain `INDETERMINATE`.

## 4. Content tree identity is not archive byte identity (A6)

`ARCHIVE_BYTE_IDENTITY` and `CONTENT_TREE_IDENTITY` are always retained as two
separate statements and are never merged into a single `MATCH`.

- `ARCHIVE_BYTE_IDENTITY` is the SHA-256 digest of the compressed archive
  bytes themselves; `ARCHIVE_BYTES_DIFFER` may occur because of tool version,
  embedded timestamps, member order or metadata.
- `CONTENT_TREE_IDENTITY` is the SHA-256 digest over canonical serialization
  of the sorted `(relative path, file SHA-256)` list.

A content-tree claim requires explicit checking of all five items: relative
paths, file byte digests, file count, symbolic links and special files, and
necessary attributes and permission semantics. Content tree agreement never
implies archive byte agreement. The five-item verification rule in
`standards/release-lifecycle.md` remains in force.

## 5. Seven-field interface contract scope (A8)

The seven conclusion-level fields in
`docs/simulation-public-interface-study.md` are sufficient to **begin public
contract review**, and are not sufficient to support complete marine
engineering simulation data exchange. Three fields require focused review:

- `metric_id`: must resolve to a whitelisted public metric definition stating
  the metric name, unit, dimension, scope of applicability, precision and
  significant figures. A same-name metric with a different unit is never
  treated as the same datum.
- `result_reference`: must state file format, data type, content digest, data
  version, retrieval method and whether the object belongs to the public layer.
  A bare address without version and integrity information is insufficient.
- `verification_status`: limited to the four-state vocabulary `MATCH`,
  `MISMATCH`, `INDETERMINATE`, `BLOCKED`, and applies only to its corresponding
  verification object. It is never an engineering safety verdict and never
  implies `ENGINEERING_VALIDITY=MATCH`.

Implementation of a platform interface waits for three preconditions: the first
genuine P4 external reproduction record, completion of public contract review,
and a separate mandate. Private engineering models, implementation parameters,
material formulations, control laws and calibration values stay outside the
public contract.

## 6. Incremental evidence and long-term preservation discipline (A5 / A7)

A master record plus non-overwriting supplements remains the P4/OVC-11C record
structure. Three rules are fixed:

1. each supplement carries a unique identifier;
2. each supplement references the same master record and its target anchor;
3. a correction is a new record, never an in-place edit of history.

C1–C5 may be completed in any order, provided the final full traceability chain
can be reconstructed. No additional templates or fields are introduced while no
first real external record exists.

Long-term preservation states remain `INDETERMINATE`; the key-continuity states
`trust_root_bootstrap=INDETERMINATE` and
`publisher_key_registry=INDETERMINATE` remain unchanged. Request frequency is
not increased, the verification threshold is not lowered to obtain `MATCH`,
and no new mirror-monitoring engine is built. When a second preservation domain
is actually obtained, six steps are required:

1. actual publication by an external operating domain;
2. independent acquisition of a DOI or stable record identifier;
3. retrieval of the original bytes;
4. SHA-256 recomputation;
5. comparison with the designated anchor digest;
6. retention of the actual observation timestamp and result.

A second preservation operating domain is **not** automatically an independent
transparency-log witness. These remain two separate evidence targets.

## 7. OVC-16 priorities and frozen scope

OVC-16 (First Independent Engineering Reproduction) is an external-adoption
priority round, not a code-growth round. Only four work items are retained:

| Priority | Item | Current state |
|---|---|---|
| P0 | First genuine external human reproduction | Awaiting a real external participant; never simulated or filled in by the project |
| P1 | OVC-11C evidence closure | Awaiting real external C1–C5 facts |
| P1 | Second long-term preservation domain | Awaiting authorization and real external publication |
| P2 | Public simulation interface contract review | Active as contract review only; no implementation layer |

Frozen: OceanVerify V1.2.9; V1.3.0 not started; no new OVE module; no new
physical algorithm; no new scoring system; no new trust-root system; no
AI-automated certification; no publication of private engineering models; no
marine-simulation implementation layer; no additional gate added solely to
increase test counts.

The fixed states remain:
`ENGINEERING_VALIDITY=NOT_JUDGED`, `TRUST_VERIFICATION_STATUS=NOT_JUDGED`,
`PUBLISHER_TRUST=NOT_JUDGED`, `REVIEW_STATUS=NOT_REVIEWED`,
`PRESERVATION_COMPLETENESS=INDETERMINATE`,
`GLOBAL_LOG_CONSISTENCY=INDETERMINATE`,
`INDEPENDENT_ADOPTION=INDETERMINATE`,
`OVERALL_ASSURANCE_STATUS=INDETERMINATE`.

The objective is not to make every result `MATCH`; it is to ensure no result can
be manipulated.
