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

It fetches the manifest, checks it, fetches the anchor, fetches every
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

- the address of the anchor bytes, with the digest those bytes must have;
- the address of every material the run needs, with the digest of each;
- the addresses of the protocol, the record schema and the registry index.

The manifest is the only thing you need to be given. Everything else follows
from it.

**The manifest is an entry point, not a trust root.** It says which digest
each thing must have. The trust in the anchor comes from the release that
binds it, and the join tool reports that binding separately as
`RELEASE_TRUST_BINDING`. A manifest that changed after the release is
detected by that comparison and not by the manifest itself.

## The five steps

1. **Fetch the manifest** and read it. Nothing else is needed.
2. **Fetch each material** it names and recompute its SHA-256. A material
   whose digest differs is not the material that was published; stop there
   and say so. Do not run an unverified file.
3. **Fetch the anchor bytes** from the carrier the manifest names and
   recompute their digest against the anchor digest in the manifest. The
   anchor is a statement about a published archive, and it has to come from
   outside that archive.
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
their own name. The level gates are stated in `standards/level-gates.md` of
the counter-repository.

An AI agent may assist a human engineer through the whole procedure, and its
record is still P3. **A record of an AI execution is never a human
adoption.**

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
