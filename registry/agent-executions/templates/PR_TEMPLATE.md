# Observation record

This pull request carries one observation record and the evidence of the run
that produced it.

## Files

| File | What it is |
| --- | --- |
| `registry/agent-executions/releases/<version>/<grade>/<record>.json` | the observation record, written against the record schema |
| `registry/agent-executions/releases/<version>/<grade>/<record>.output.txt` | the raw output of the run, kept unchanged |
| `registry/agent-executions/releases/<version>/<grade>/<record>.report.json` | the machine readable report of the run, if the tool produced one |
| `registry/agent-executions/releases/<version>/<grade>/index.json` | the index of this release and this grade |

## The record

- Observation id:
- Contributor id:
- Execution id:
- The release that was reproduced (commit):
- The result that the tool reported:
- The result of the negative control:

## The three conditions, recorded apart

- Identity, as declared:
- Environment independence, and the evidence that supports the claim:
- Execution authenticity, and the raw output that supports the claim:

## The grade that is claimed, and why

State the grade you are filing under and the reason for it. An AI execution
record is filed as P3. A P4 claim needs a human who is responsible for it,
and the evidence that the machine was not the publisher's.

## What is not claimed

- Third party adoption:
- Engineering validity:
- Physical safety:
- That the publisher is trustworthy:

## Checklist before you open the pull request

- [ ] The record validates against the record schema.
- [ ] Every supplied material carries the digest of the bytes that were received.
- [ ] The raw output of the run is included and was not edited.
- [ ] The negative control was run and its outcome is recorded.
- [ ] Every obstacle was written down, in the order it was hit.
- [ ] The record contains no credential, no internal parameter, no internal measurement and no path that reveals the internal layout of the project.
- [ ] The index of this release and grade lists this record with its digest.

## For the reviewer

The reviewer checks the structure and the digests and states four things:

```
SCHEMA_VALIDATION=MATCH
RECORD_INTEGRITY=MATCH
INDEX_UPDATED=MATCH
```

A reviewer's opinion about a record is stored separately, in `corrections/`,
and is never written into the record of the submitter. A record submitted by
somebody else is never overwritten in place.
