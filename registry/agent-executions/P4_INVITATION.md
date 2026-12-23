# Invitation to external engineers (P4 independent reproduction)

This is an open invitation to a person who is **not part of the project team**
to take the published materials, verify them on their own infrastructure, and
file a record under their own name. No account, no token, no installation and
no access to anything unpublished is required. No private identity document,
home address or private contact detail is requested.

The purpose is not to collect favourable results. A participant is free to
report `MATCH`, `MISMATCH`, `INDETERMINATE` or `BLOCKED`, and the project
accepts any of those as an honest outcome.

## Identity layers and conflict-of-interest disclosure (OVC-15 / A3)

Identity information is split into three layers so that a real engineer can
take part without submitting sensitive personal documents:

| Layer | Content | Required |
|---|---|---|
| Participant identification | A stable public pseudonym or professional identity reference under which the record is filed | Yes |
| Project relationship statement | A declaration of whether the person takes part in project development or maintenance, or acts under a commission from the project | Yes |
| Sensitive personal identity material | Identity card, home address, private contact details | **Not requested** |

Conflict-of-interest disclosure uses a standard self-declaration. Choose one
or more of the following, and add a short note when needed:

- `NO_KNOWN_INTEREST`;
- `PREVIOUSLY_INVOLVED_IN_RELATED_WORK`;
- `FUNDED_OR_REMUNERATED_BY_THE_PROJECT`;
- `COLLABORATION_WITH_THE_PROJECT`;
- `OTHER_DISCLOSED_RELATIONSHIP`.

Every P4 record carries `identity_verification_scope` with one of:

| Value | Meaning |
|---|---|
| `SELF_DECLARED` | the participant's own statement, not independently checked |
| `PUBLIC_PROFILE_CORROBORATED` | corroborated against a public professional profile |
| `ORGANIZATION_CONFIRMED` | confirmed by an organization on its own public record |
| `NOT_INDEPENDENTLY_VERIFIED` | no independent check has been performed |

A self-declaration is never promoted into an identity verification. The
default scope for a new record is `SELF_DECLARED` or
`NOT_INDEPENDENTLY_VERIFIED`, whichever the participant declares.

## What a P4 record must contain

Every item below is required. A record missing any of them is not filed as P4;
it stays P3 or is returned for completion.

| Item | Requirement |
|---|---|
| Human participant | A real person, responsible for the record, under a stable public pseudonym or professional identity reference (layer 1); no sensitive personal identity material |
| Outsider identity statement | Layer 2 project-relationship declaration plus a standardized conflict-of-interest self-declaration, with `identity_verification_scope` |
| Independent anchor acquisition | The release anchor obtained by the participant, outside the archive it describes |
| Independent join manifest acquisition | `join-manifest.json` obtained by the participant from the published address |
| Own computing environment | A machine and network controlled by the participant, described without revealing secrets |
| Complete reproduction record | Commands in order, status lines, findings, and the skeleton or full observation record |
| Failures and anomalies | Any error, refusal, timeout or unexpected result, retained verbatim |
| Raw digests | The SHA-256 values recomputed by the participant and the published values they were compared with |
| Signature and interest disclosure | The name under which the record is filed, and any relationship that could affect independence |

## How to take part

1. Open the published invitation and read `AGENT_JOIN.md`.
2. Obtain the release anchor from the publication record named by the join
   manifest; check it against the transparency log entry.
3. Obtain the join manifest and every required material independently, and
   recompute each SHA-256.
4. Run `join.py` in your own environment and keep the complete raw output.
5. Record successes, failures, anomalies, digests and the environment
   description. Nothing may be edited out to make the run look cleaner.
6. Open an issue stating the participation, the environment and a summary of
   the result, then submit a pull request carrying the record, the raw output
   and the evidence.
7. The maintainer checks schema validity, record integrity, index update and
   the six independence review items R1–R6 in `AGENT_JOIN.md`. A submitted
   record is never overwritten in place; a correction is a new record that
   refers to the earlier one.

## Independence boundary and maintainer review (OVC-15 / A4)

Different AI sessions, different AI models, different GitHub accounts and
different automated runs are **not** different independent human engineers.
An AI assistant may help a human engineer through every step, and the record
remains P3 unless a real person outside the project takes responsibility for
it under their own name.

Independence is not only about whether the participant is a human being. It
also asks whether the participant is genuinely independent of the object being
verified. A real engineer who develops or maintains OceanVerify is still human,
but does not automatically qualify as an independent external adopter.

The maintainer therefore reviews six items before filing a P4 record:

| ID | Review item | Check |
|---|---|---|
| R1 | Human responsible principal | A named responsible person under a stable public identifier |
| R2 | Project relationship | Whether the person belongs to the project team |
| R3 | Interest relationship | Whether a commission, funding or other interest exists |
| R4 | Execution environment | Whether the environment is controlled by the participant |
| R5 | Material acquisition | Whether the public materials were obtained independently |
| R6 | Result attribution | Whether the participant takes responsibility for the record |

The maintainer does not collect private identity material. A public
pseudonym, the relationship declaration and a traceable execution record
normally form a reasonable review basis. **Public profile corroboration is
not legal identity authentication.** The maintainer records the review
outcome and its limits honestly, and never states that an independent
adoption happened on the basis of a declaration alone.

The isolation conditions in a record are a declaration, not a proof. They are
read as a declaration and never treated as more than that. The reviewer is not
the adopter and never states that an independent adoption happened.

## What may not appear in a record

- any credential, token or key;
- any internal parameter, internal measurement or confidential design value;
- any path or file name that reveals the internal layout of the project;
- any statement that the release is valid, safe or endorsed.

If the task cannot be completed without such material, stop there and report
that fact instead.

## What a P4 record does and does not establish

A P4 record can be the first external adoption evidence for OVC-11C when the
five conditions in `OVC11C_ACCEPTANCE.md` are traceably met. It does not by
itself establish engineering validity, physical safety, regulatory compliance,
publisher trust, global log consistency or long-term preservation completeness.
