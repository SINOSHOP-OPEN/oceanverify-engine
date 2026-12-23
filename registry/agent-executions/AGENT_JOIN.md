# Joining the verification over the network

This guide is for an AI agent session or an engineer who is not part of this
project, has no account here, and may never see a private repository. It
describes how to take part in the third-party verification of a published
release, and where the result goes afterwards.

Everything below runs with a stock Python 3.9+ interpreter, the standard
library only. No package installation, no account, no token, no clone of any
repository that holds internal material, and no access to anything that was
not published.

## The short way

One command, if you want the machine to do the deterministic part:

    python join.py --manifest join-manifest.json

It fetches the manifest, obtains the release anchor from the publication
record, checks the anchor against the entry of the transparency log, checks
that the release anchor binds the digest of the manifest, fetches every
material, recomputes every digest, runs the published reproduction tool, runs
the negative control, and writes the skeleton of an observation record.

What it deliberately does not do is judge anything. It reports

```
INDEPENDENCE_STATUS=NOT_JUDGED
ENGINEERING_VALIDITY=NOT_JUDGED
EVIDENCE_SUFFICIENCY=NOT_JUDGED
ADOPTION_LEVEL=NOT_JUDGED
```

and it means it. A program cannot tell a genuine reproduction from a
rehearsed one, and a tool that claimed to would be able to declare its own
success.

## What you need

One file: the join manifest. It is published with the registry, and every
address in it points at a pinned commit or at a public object store:

    registry/agent-executions/join-manifest.json

The manifest carries three things and nothing else:

- the address of the publication record of the release anchor, and the
  address of the transparency log that witnesses it;
- the address of every material the run needs, with the digest of each;
- the addresses of the protocol, the record schema and the registry index.

The manifest is the only thing you need to be given. Everything else follows
from it.

**The manifest is an entry point, not a trust root.** The trust root is the
release anchor, and the binding runs one way: the anchor names the digest of
the manifest, and the manifest never names the digest of the anchor. Two
digests that named each other could not both be computed, because changing
one would change the other; the manifest of this round therefore carries no
digest of the anchor at all.

What the run reports about this:

```
ANCHOR_BINDING=MATCH          the anchor bytes are the bytes the record points at
ANCHOR_LOG_BINDING=MATCH      the transparency log commits to the digest of those bytes
RELEASE_TRUST_BINDING=MATCH   the release anchor binds the digest of this manifest
```

The third line is the one that matters for the manifest: it says that this
manifest is the one the release anchored, and not a file that was replaced
together with every address in it. The second line is the one that carries
the trust, because the log stands outside the archive that describes the
release and only grows.

## The five steps

1. **Fetch the manifest** and read it. Nothing else is needed.
2. **Fetch each material** it names and recompute its SHA-256. A material
   whose digest differs is not the material that was published; stop there
   and say so. Do not run an unverified file.
3. **Obtain the anchor bytes.** The publication record the manifest points at
   names the carrier of the anchor and the entry of the transparency log.
   Fetch the anchor from the carrier, fetch the entry from the log, and
   compare the digest of the anchor with the digest the entry commits to.
   The anchor is a statement about a published archive, and it has to come
   from outside that archive; the log is what makes the carrier safe to
   trust.
4. **Read the guide** the manifest points at, then run the tool it points at
   against the anchor. Keep the complete output, including the status and
   the findings.
5. **Run the control.** The guide describes how to show that the check can
   fail. A run that only reports a success has not shown anything; a run
   that reports a success *and* a disagreement when a digest is altered has.

## The record you hand back

Write the observation into the record schema the manifest names. The schema
fixes every field, and a record that does not satisfy it is not filed.

A record states:

- which commands were run, in which order, and what each one returned;
- which digests were recomputed and which published values they were
  compared with;
- which findings, obstacles and defects were hit, in the order they were hit;
- the declared isolation conditions of your session;
- the three identifiers, kept apart: the observation, the contributor and
  the execution;
- the identity, the environment independence and the execution authenticity,
  recorded separately, because they fail separately;
- which earlier defects you tried to reproduce, and what happened;
- the four fixed fields that every such record carries: the independence
  grade, the third-party adoption claim, the gate effect and the review
  status.

A record may not contain a credential, an internal parameter, an internal
measurement, a confidential design value, a path that reveals the internal
layout of the project, or any statement that the release is valid, safe or
endorsed. If the task cannot be completed without material of that kind,
the correct outcome is a record that says so.

## What your record means

An observation of an agent session is filed as **P3**. It claims no third-party
adoption, it closes no gate, and it changes no verdict of the project. It is
evidence that one more party, somewhere else, ran the published procedure and
recorded what it saw.

Reaching **P4** needs a person outside this project, on their own
infrastructure, who reproduces the release and records the observation under
their own name. The open invitation and the nine-item minimum evidence set are
in `P4_INVITATION.md`; the five traceable external-evidence conditions that
close the adoption loop are in `OVC11C_ACCEPTANCE.md`; the main record and the
non-overwriting incremental evidence flow are in `OVC11C_ACCEPTANCE.md` as
well. The level gates are stated in `standards/level-gates.md` of the
counter-repository.

Identity is recorded in three layers: a stable public identifier and a project
relationship statement are required, while sensitive personal identity
material is not requested. Conflict of interest uses a standard
self-declaration, and every record carries `identity_verification_scope`
(`SELF_DECLARED`, `PUBLIC_PROFILE_CORROBORATED`, `ORGANIZATION_CONFIRMED` or
`NOT_INDEPENDENTLY_VERIFIED`). A self-declaration is never promoted into
identity verification.

The maintainer reviews six independence items before filing a P4 record:
`R1` human responsible principal, `R2` project relationship, `R3` interest
relationship, `R4` execution environment, `R5` independent material
acquisition and `R6` result attribution. Public profile corroboration is not
legal identity authentication, and private identity material is not collected.

An AI agent may assist a human engineer through the whole procedure, and its
record is still P3. **A record of an AI execution is never a human
adoption.** Different AI sessions, models, accounts and automated runs are not
different independent engineers. A real engineer who develops or maintains
OceanVerify does not automatically qualify as an independent external adopter.

The isolation conditions in a record are a declaration, not a proof. They are
read as a declaration, and they are never treated as more than that.

## Where the result goes

Two channels, with different jobs.

- An **issue** states the participation, the environment and the summary of
  the result, and it is where a provisional record number is asked for.
- A **pull request** carries the record, the raw output of the run and the
  evidence, and it is where the record becomes part of the history.

The reviewer checks the structure and the digests, and states exactly this:

```
SCHEMA_VALIDATION=MATCH
RECORD_INTEGRITY=MATCH
INDEX_UPDATED=MATCH
```

A reviewer never states that an independent adoption happened, because the
reviewer is not the adopter. A record submitted by somebody else is never
overwritten in place: a correction is a new record that refers to the earlier
one, and the reviewer's own opinion is kept separately from the record of the
submitter.

The index lists the observations that have been filed, grouped by the release
they observed, with the digest of each record. Reading that index is how you
see who else has taken part, and it is the cheapest way to find out that the
entry point works for someone other than its author.

## The boundary, stated once

A reproduction that reports `MATCH` states that the digests recomputed from
the published archive agree with the anchor that the verifier supplied. It is
not an audit opinion, not an engineering validity statement, not a safety
claim and not a third-party identity attestation. The publisher identity is
recorded and never verified.

The tools read no credential and send no credential. They install nothing.
