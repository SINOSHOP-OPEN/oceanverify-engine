# Invitation to external engineers (P4 independent reproduction)

This is an open invitation to a person who is **not part of the project team**
to take the published materials, verify them on their own infrastructure, and
file a record under their own name. No account, no token, no installation and
no access to anything unpublished is required.

The purpose is not to collect favourable results. A participant is free to
report `MATCH`, `MISMATCH`, `INDETERMINATE` or `BLOCKED`, and the project
accepts any of those as an honest outcome.

## What a P4 record must contain

Every item below is required. A record missing any of them is not filed as P4;
it stays P3 or is returned for completion.

| Item | Requirement |
|---|---|
| Human participant | A real person, responsible for the record |
| Outsider identity statement | A declaration that the person is outside the project team, with a conflict-of-interest disclosure |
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
7. The maintainer checks schema validity, record integrity and index update
   only. A submitted record is never overwritten in place; a correction is a
   new record that refers to the earlier one.

## Independence boundary

Different AI sessions, different AI models, different GitHub accounts and
different automated runs are **not** different independent human engineers.
An AI assistant may help a human engineer through every step, and the record
remains P3 unless a real person outside the project takes responsibility for
it under their own name.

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
