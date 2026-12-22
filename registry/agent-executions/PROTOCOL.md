# Agent execution observation protocol (OVC-11, controlled agent sessions)

> Purpose: define how a session that is not a human third party may execute the published
> reproduction entry under a controlled protocol, how the result is recorded, and — more
> importantly — what such a result may never be used for.
>
> This file contains no implementation parameter, no model detail and no calibration value.
> It is a rule layer document.

## 1. What this protocol is for

The published third-party reproduction entry already exists and is readable by anyone.
What is still missing is a first observation of it by a party outside the publishing
domain. A human engineer is the intended executor. A controlled agent session is a
**second path to the same observation**, and this protocol fixes the conditions under
which such a session may run and how its output is recorded.

The reason to run it at all is not to obtain a stronger claim. It is to test the
**entry itself**: whether a reader who starts from the public guide alone can reach a
result without asking the project anything. That question is answered by the
observation, and it is answered before any external party has been found.

## 2. The one rule that governs everything else

**An agent execution observation is P3 evidence. It is not P4.**

`standards/level-gates.md` defines P4 as *independent recomputation and review, carried
out by a party distinct from the author*. A controlled agent session fails that condition
in every case that matters here:

| Condition | Held? | Reason |
|---|---|---|
| Executor is distinct from the author | no | same model family, same operator, same machine |
| Executor understands the method independently | no | the method is executed by following the published guide, which is exactly the point |
| Executor has no access to project internals | only by declaration | the session shares a host and an operator with the project |
| Executor could be a witness against the publisher | no | it holds no standing outside the project |

The record therefore carries `independence_grade=P3`, `third_party_adoption_claim=NOT_CLAIMED`
and `gate_effect=NONE`. These are fixed values in `registry/agent-executions/schema.json`
and are not parameters a submitter may relax.

`registry/reproductions/` remains the only place where a third-party record lives. An
agent observation is never filed there, and the two registries are never merged.

## 3. Conditions of a controlled run

The submitter declares each condition in `isolation_conditions`. The declaration is a
**claim, not a verified fact** — this protocol has no automated checker for it, so a reader
must treat every field as something the submitter asserts. The conditions are:

1. **New session, no project context.** The session starts without the project's
   conversation history, notes, test logs, reports or prior results.
2. **No internal material.** Only published artefacts are supplied. Nothing unpublished,
   nothing from a working tree, no internal report.
3. **No expected conclusion.** The session is not told which outcome to expect. It is not
   handed a digest that would let it confirm a known answer by construction.
4. **Outside every project working tree.** The run happens in a directory that holds no
   project files.
5. **Raw output kept.** The complete stdout, stderr and exit code are captured, including
   the failure cases.

## 4. What the session is given

Exactly four items, each with the digest of the bytes actually received. The digests are
published in `verify/reproduce-manifest.json` under `entry_points`, and the anchor digest
is published in `reports/release/anchor-publication.json` and in the transparency log.

| Role | Item | Published at |
|---|---|---|
| `ANCHOR` | the external anchor | the carrier named in `reports/release/anchor-publication.json` |
| `REPRODUCE_TOOL` | `verify/reproduce.py` | the raw endpoint of the repository that holds the entry |
| `GUIDE` | `verify/REPRODUCE.md` | same repository |
| `PUBLICATION_RECORD` | `reports/release/anchor-publication.json` | the repository that holds the publication record |

The anchor **must** be obtained from outside the archive it describes. An anchor stored
inside that archive is self-declared, and the tool refuses it by design. The carrier named
in the publication record is a retrieval path only: the trust of the publication rests on
the transparency log, which commits to the digest of the anchor, carries the publisher
signature and carries the verifiable integration time.

The record states where each item came from and what its bytes hashed to. It does not
state that any of them is trustworthy.

## 5. What the session runs

The published entry point, exactly as the guide describes it, with no modification of the
tool and no modification of the anchor:

```
python verify/reproduce.py --anchor <the external anchor> --json
```

The tool uses the standard library only, reads no credential, sends no credential, and
reports one of four states: `MATCH`, `MISMATCH`, `INDETERMINATE`, `BLOCKED`. It never
reports `PASS`. The session must not edit the tool to make it succeed, must not retry
with a different anchor until something passes, and must not present a failure as a
success.

All four states are acceptable outcomes of a controlled run. A run that ends in
`MISMATCH` and a run that ends in `MATCH` are both valid observations, and the second is
worthless if the first was never attempted.

## 6. The adversarial check is mandatory

An observation with no adversarial check cannot show that a `MATCH` means anything: a
tool that always answers `MATCH` would produce the same record. Every observation
therefore carries at least one deliberately altered input and the outcome it produced.

The checks that matter for this entry, in order of value:

1. **Altered anchor.** Change one digest in the anchor and re-run. The expected outcome
   is `MISMATCH` with the differing file named, or `INDETERMINATE` if the alteration
   breaks the binding.
2. **Anchor moved inside the archive.** The expected outcome is a refusal: the tool must
   not treat an anchor from inside the archive as an anchor at all.
3. **Unreachable baseline.** The expected outcome is `INDETERMINATE` or `BLOCKED`, never
   a silent fallback to a local directory.
4. **Content tree versus archive bytes.** A verifier who fetches from a different endpoint
   may hold different compressed bytes and the same content tree. The expected outcome is
   `MATCH` on the content tree, with the archive-byte difference reported separately.

`check_passed` in the record is a test-case outcome in the tool-local result domain. It
is never written as `PASS` and is never an evidence verdict.

## 7. What the record may and may not say

The record states: what was given, with which digests; what was run, verbatim; what the
environment was; what came back; what failed; and what the adversarial checks produced.

The record never states, and may never be read as stating:

- that the release was independently reproduced by an outside party;
- that the engineering is valid, or that any physical conclusion holds;
- that the publisher is trustworthy;
- that the result was reviewed;
- that any gate is closed or any requirement is satisfied.

The last one is mechanical. `gate_effect` is a fixed `NONE`, so writing a record cannot
change a gate count, a status in `reports/release/`, or the contents of
`registry/reproductions/`. The four verdicts `engineering_validity`,
`trust_verification_status` and `publisher_trust` stay `NOT_JUDGED`, and `review_status`
stays `NOT_REVIEWED`, exactly as in the third-party registry.

## 8. What the observation is worth

The value of a controlled run is not the verdict it produces. The verdict is already
produced by the project itself, and one more internal verdict changes nothing. The value
is in the three findings it can produce that the project cannot produce for itself:

1. **Documentation defects.** Where the published guide is ambiguous, incomplete, or
   requires knowledge the project has and a reader does not. Every such defect is found
   now rather than by the first real external party, whose first impression is the only
   one that counts.
2. **Reachable-or-not.** Whether the public entry is actually reachable from outside,
   anonymously, without credentials. A guide that only works for someone who already has
   the repository is a guide that has not been tested.
3. **Falsification capability.** Whether the entry can fail. A tool that cannot be made to
   report a difference has not been shown to report agreement meaningfully.

## 9. Boundary

Software and evidence layer only. An agent execution observation is not an audit opinion,
not an engineering validity statement, not a safety claim, not a third-party identity
attestation and not an endorsement of any implementation. It carries no implementation
parameter and no calibration value. It is recorded for the purpose of testing the
published entry, and it is published in full including every failure.

The next formal review of OceanVerify is triggered by a real external adoption, by a
second independent preservation domain, or by an independent transparency-log witness.
This protocol produces none of those three, and no number of agent observations can
substitute for them.

## 10. Findings from the first controlled run

The first run under this protocol was started on 2026-12-22. It was handed a materials
table whose "链接" column held human-readable descriptions rather than requestable URLs.
It initially failed to act on it, and the way it recovered is the finding.

An earlier draft of this section claimed the run "never downloaded a single material"
and that the entry could not be reached at all. **That claim was wrong and is
withdrawn.** The run did reach every material and did verify every digest by itself.
The defect is narrower, and more serious for that reason.

### 10.1 The published guide describes no retrieval path

`verify/REPRODUCE.md` contains **no URL and no repository path**. Its section "Step 1 —
obtain the anchor" describes the fourteen anchor fields and never states where the
anchor is published or how to fetch it. `verify/reproduce-manifest.json` stores the four
entry digests but no retrieval path either. The carrier is recorded only in
`reports/release/anchor-publication.json`, which a reader must already know to look
at, inside a repository, at a known commit.

The entry is nonetheless reachable, and the first run proved it: it resolved the two
repository names through the **public, unauthenticated GitHub API**, enumerated the tree
at the pinned commit, then downloaded all five materials and independently recomputed
every digest. Every value it computed matched the published one.

So the defect is not that the entry is broken. The defect is that **the document does
not describe it**, and a reader must reconstruct the missing instructions from public
sources. The cost is measured, not estimated:

| Item | Observed on 2026-12-22 |
|---|---|
| Tool calls spent before the first network request | 21 of 50 |
| Calls that pointed at the operator's local project directory or library | 14 of those 21 |
| Wrong-path fetch before the correct one | 1 (`anchor-publication.json` at repository root → `404`) |
| Transient TLS failures on `raw.githubusercontent.com` | 1 (`http=000`), cleared by retry |
| Digests independently recomputed and matched | 5 of 5 |

Two of those five rows deserve to be stated plainly. The **14 local-disk and library
calls** are the worst: a reader who cannot resolve a material from the document goes
looking for it, and on a shared host "looking for it" means reading the project. And
the **transient TLS failure** is a property of the network path, not of the reader; the
guide says nothing about it, so the reader cannot tell a network outage from a broken
link and may report the wrong thing.

### 10.2 The published guide asks for agreement but never for disagreement

`verify/REPRODUCE.md` contains **no instruction to make the tool fail**. The words
*tamper*, *falsif-*, *adversarial* and *"can fail"* do not occur in it. "What is
deliberately not supported" lists what the tool refuses to do, and a reader who follows
the document to the end produces a `MATCH` and stops.

This is the more serious of the two gaps, because the whole point of the entry is that
agreement must be earned rather than observed. The falsification requirement currently
exists only in this protocol — an internal file, published beside the entry but not
part of it, and not referenced by it. A reader arriving at the published guide alone
will never run an altered anchor, will never see the tool refuse one taken from inside
the archive, and will never learn whether the tool could have said `MISMATCH` at all.

The first run confirms the prediction: it was on the path to a `MATCH` and had no
instruction that would have made it test the opposite.

### 10.3 Isolation is a declaration and is not technically enforceable here

The session shared a host and an operator with the project. It read files outside its
workspace and reached into a project library. The conditions in section 3 could not be
enforced, only asserted, exactly as section 3 says they must be.

No implementation parameter, calibration value or control setting entered the executed
context. A keyword scan of the material actually read returned only qualitative labels
— a drawing label, a design phrase, and a description of a fixture interface — and no
numeric value of any kind. That is a fact about this run, not a guarantee about the
next one, and it is recorded as an environment observation, not as a clean result.

### 10.4 Identity and memory are injected, not chosen

The session did not start empty. It received an identity file, an organizational
persona, a long-term-memory recall that returned project paths, and library searches
that returned internal documents. A session cannot be made unaware of what the host
pre-loads into it.

The consequence for this protocol is a permanent one: **an agent session on a shared
host is never a cold start.** It remains P3 by the reasoning in section 2, but the
honest description of any such run is "a project-adjacent session on an isolated
workspace", and the record must say so.

### 10.5 The published bundle ships one signed checkpoint twice, and both forms verify

`reports/release/anchor-publication/` carries the signed checkpoint twice: embedded in
`inclusion-proof.json`, and as the file `checkpoint.txt`. The embedded copy uses LF line
endings. The file copy uses **CRLF**.

The signature was computed over the LF bytes, so a direct check of the raw file bytes
fails: the log never signed those bytes. The project's own verifier does not fail,
because it normalises the note before checking it, and the reason is written down in
`verify/transparency_log.py`, function `signed_note_bytes`:

> A transparency log writes a note with one line feed after every line and signs exactly
> those bytes. A transport may rewrite the line endings of the note on its way, so the
> note is normalised once before it is checked [...] a note whose lines all end with a
> carriage return and a line feed is taken in the form of the log, with the carriage
> returns removed; a note that mixes the two forms [...] are refused. The note is not
> tried in two forms. A note that is tried in two forms verifies in a form that nobody
> signed.

Under that rule the published `checkpoint.txt` verifies. The signed bytes are the three
checkpoint lines joined with LF and terminated by a single newline, the key hint inside
the signature matches the log key, and `tools/verify_anchor_bundle.py` reports
`BUNDLE_INTEGRITY=MATCH` on the published bundle.

This was **initially recorded here as a defect in the published artefact**, and the
claim was withdrawn on 2026-12-22. It came from checking the signature with `openssl`
directly, without the normalisation the project performs. The instructive part is that
the independent session reached the same wrong conclusion before reasoning its way out
of it: a reader who does not know the rule will read a CRLF copy as a broken artefact
and may report the release as unverifiable. The rule belongs in the published guide.
That is a documentation gap, not a defect in the artefact.

The publication record's `log_index` matches the `logIndex` **inside** the inclusion
proof, while the API's entry-level `logIndex` field carries a different number. The two
are different namespaces over a sharded log rather than two views of one number, and
the bundle records the value the proof verifies against.

### 10.6 The second run succeeded where the first was blocked, and corrected two of this document's own claims

The session was continued on 2026-12-22 with the same five materials and produced a
full report (`haigong01_report.md`, archived under the session workspace) plus a
re-runnable script (`verify_haigong01.py`). It re-fetched and re-digested all four
materials, recomputed the digests of all thirteen bundle files, verified the publisher
signature, verified the RFC 3161 timestamp token, and ran the reproduction tool twice,
both times with `EXIT=0` and `status=MATCH`.

Two claims made earlier in this document were **wrong** and are corrected here. The
corrections are recorded in `records/AGENT-OBS-2026-12-22-01.json` under a correction
notice, and the corrected results are carried by `records/AGENT-OBS-2026-12-22-02.json`.

1. **The inclusion proof root IS independently recomputable, and the bundle is
   self-sufficient for it.** The earlier text said the bundle does not carry the
   leaf-encoding convention and that the submitter could not reproduce the root. Both
   were wrong. The bundle carries the canonical body in `rekor-entry.json` and the
   checkpoint in `inclusion-proof.json`; the leaf is `sha256(0x00 || canonical body)`
   and the root is the third line of the checkpoint, and the RFC 6962 inclusion
   algorithm over those values reproduces the recorded root
   `114f5aa89de7ea35648e830eea371620eaea9f4859a65d713a76700f8c7e8cc5` exactly.
   The earlier failure was a **defect in the submitter's method**, not a gap in the
   bundle: a prefix-less simplified tree hash was used instead of the standard RFC 6962
   algorithm with the `0x01` prefix, and it was evaluated against the live tree rather
   than the bundle's static snapshot. A tree that is still growing cannot be checked
   against a snapshot of itself; the bundle exists precisely to make that check possible
   offline, and it does.

2. **The verifying variant of the checkpoint was mislabelled, and the defect claim was
   withdrawn.** The submitter first recorded the CRLF line endings as a defect in the
   published artefact. That claim is withdrawn. The project normalises the note by
   design, with the reason written down in `signed_note_bytes`, and the published
   `checkpoint.txt` verifies under that rule; `verify_anchor_bundle.py` reports
   `BUNDLE_INTEGRITY=MATCH`. The signed text that verifies is the three checkpoint lines
   joined with LF and terminated by a **single** newline. The session's own conclusion
   — that its failure was a limit of its method — was correct.

   What survives from this line of inquiry is a documentation point rather than a
   defect: the normalisation rule is written down in the source but **not** in the
   published guide, and both the session and the submitter read a CRLF copy as broken
   before finding it out. A reader who stops there reports the release as unverifiable.

3. **The session's attribution was right, and the reason it was right is instructive.**
   The session tried three variants of the signed text, all failed, and a control group
   using the live Rekor public key also failed, so it concluded that the failure was a
   limit of its own method. It was. The variant that verifies was the one the session
   did not try. **A control group is only evidence when it succeeds.** A control group
   that also fails is equally consistent with a defect in the artefact and with a
   defect in the method, and it cannot discriminate between them.

### 10.7 A method note: three errors in two days, and what each one cost

Every error in this section was made by someone who was being careful. Recording how
they happened is more useful than recording that they happened, because each one is a
trap that the next reader will fall into.

**Trap 1 — verifying against the live thing instead of the snapshot.** The inclusion
proof was checked against the live log rather than against the bundle's own copy of the
proof, using a tree hash without the RFC 6962 `0x01` prefix. A tree that is still
growing cannot be checked against a snapshot of itself, and the snapshot exists
precisely so that it can be. Two errors pointed the same way, and both produced a
confident "cannot be reproduced". *Rule: check an artefact against the artefact.*

**Trap 2 — using the wrong tool for the artefact.** The checkpoint signature was
checked with `openssl dgst` over hand-assembled byte strings, while the project
verifies it through a documented normalisation step. The hand-built strings never
matched because the log never signed those bytes. The tool that knows how the artefact
was built was not the tool that was used. *Rule: find the project's own reader before
inventing one.*

**Trap 3 — a failing control group proves nothing.** The session's control group used
the live Rekor public key against the live checkpoint and also failed, which the
session read as "the failure is in my method, not in the artefact". It happened to be
right, but the reasoning does not hold: a control group that fails is equally
consistent with a broken artefact and with a broken method. The submitter reached the
same wrong conclusion by a different route — checking the raw CRLF bytes directly and
concluding the artefact was broken — and the two conclusions were opposites drawn from
comparable evidence. *Rule: a control group is evidence only when it succeeds. When it
fails, the question is unanswered, and it must be reported as unanswered.*

The third trap has a corollary for this protocol. The `check_passed: false` values in
the two observation records are not failures of the release; they are the protocol
working. A record that says "this was not tested" is more useful than one that says
"this passed", and it is the only form of the claim that stays true when the next
reader runs the same check.

### 10.8 One redaction rule for the command list

The observation records keep the executed commands verbatim, because a record that
hides what was run is not evidence. Those commands contained the operator's local
absolute paths, including the names of the operator's own project directories and the
agent installation directory. The registry lives in a public repository, so the path
text is replaced with placeholders in the published records.

The redaction replaces **path text only**. The commands, their order, what they
targeted and what they returned are unchanged, and the fact that the session read
outside its own workspace is stated in the isolation declaration rather than hidden.
Two further points stay in the record because they are the finding: the attachment
stated the expected digests, so the expected conclusion was not withheld, and the
session's first commands reached into the operator's local directories.

### 10.8 What follows

1. The materials given to a session must be machine-readable. `MATERIALS.csv` in this
   directory carries the full URL, SHA-256 and byte count of every item and is meant to
   be handed over as a file, not re-typed from prose. It is UTF-8 **with** a byte-order
   mark, so a reader must open it with `utf-8-sig`; the mark is kept deliberately,
   because the first run received a table produced the same way and a reader must not
   have to guess the encoding.
2. The published guide must answer two questions on its own: **"where do I get the
   anchor?"** and **"how do I check that this tool can fail?"**. Both are changes to
   `verify/REPRODUCE.md` and `verify/reproduce-manifest.json`, which are inside the
   release anchor, and therefore require a full release-chain rebuild. This is the
   highest-value item found so far, and it is **not** filed here: a finding about a
   published artefact is not a record about an executed run.
3. The published bundle must be internally consistent. `checkpoint.txt` has to carry the
   same bytes as the checkpoint embedded in `inclusion-proof.json`, and the bundle has to
   state which field of the log API corresponds to the `log_index` it publishes. These
   are changes inside the release anchor and belong to the same rebuild as item 2.
4. Every future session must declare what the host injected into it. The declaration
   field exists for exactly this case.
5. The first observation is filed as `records/AGENT-OBS-2026-12-22-01.json`. Its
   `ALTERED_ANCHOR` check carries `check_passed: false`, and that `false` must survive
   into every later copy of this record. A record whose falsification check was never
   attempted says exactly that, and it is not a defect in the record.
6. The second observation is filed as `records/AGENT-OBS-2026-12-22-02.json`. It carries
   the successful re-run and the two corrections to the first record, and its
   `CHECKPOINT_SIGNATURE` and `ALTERED_ANCHOR` checks also carry `check_passed: false`,
   for the stated reasons. Both `false` values are load-bearing.
7. **Gaps now confirmed against published artefacts**, ready to be fixed in one
   maintenance pass. The first two are inside the release anchor and therefore require
   a full release-chain rebuild; the last three are documentation or disclosure gaps in
   the published entry:

   | # | Gap | Where | Confirmed by |
   | --- | --- | --- | --- |
   | D1 | No URL and no path to the anchor anywhere in the guide | `verify/REPRODUCE.md` | both runs |
   | D2 | No instruction anywhere to make the tool fail | `verify/REPRODUCE.md` | both runs |
   | D3 | The rule that lets a CRLF checkpoint verify is in the source but not in the guide, so two independent readers read it as broken | `verify/REPRODUCE.md` | both runs + submitter |
   | D4 | The bundle declares the timestamp proof valid, but no verifier re-checks it, and the SET signing key is not published, so the claim cannot be reproduced from the bundle | `reports/release/anchor-publication/` | second run + submitter |
   | D5 | The RFC 3161 token post-dates `published_at` and neither the record nor the guide says that it was obtained afterwards as a supplementary proof | `verify/REPRODUCE.md`, `reports/release/anchor-publication.json` | second run |

   D3 is the same class of gap as D1 and D2: the artefact is sound and the *published
   description of it* is not. A reader is asked to verify something whose verification
   rule they cannot see.

8. A published finding is not a record about an executed run. The gaps above belong in
   the release change that fixes them, not in this protocol, and this protocol records
   only what the two runs actually observed.

9. **Two claims made earlier in this document were wrong and are corrected above.** The
   inclusion proof root is recomputable from the bundle alone, and the CRLF checkpoint
   is not a defect. Both corrections were reached by the submitter re-running the
   checks after the second observation came in, and both are recorded in the two
   observation files under an explicit correction notice. A protocol that keeps its
   earlier errors because nobody re-checked them is worse than no protocol.
