# Submitting a participation record

Two channels, two different jobs.

| Channel | What it carries | What it is not |
| --- | --- | --- |
| Issue | the participation statement, the environment description, the summary of the result, a request for a provisional record number, and the report of a failure | the final evidence. An issue can be edited, so it is never the record itself |
| Pull request | the observation record, the raw run output, the evidence files, the index update | a request to be judged. The reviewer checks the structure and the digests, and nothing else |

The order is fixed.

1. Open an issue. It states who is participating, on what infrastructure, and what was reproduced. A provisional record number is given in the issue.
2. Run the published procedure. The raw output of the run is kept.
3. Write the observation record against the record schema and sign it with your own identity.
4. Open a pull request with the record, the raw output and the evidence.
5. The reviewer checks four things and states them: the schema, the digest of the record, the index update, and whether the record already exists.
6. The pull request is merged and the original commit and its history stay in the repository.

## The four rules about other people's records

1. A record submitted by somebody else is never overwritten in place. A correction is a new record that refers to the earlier one.
2. The reviewer's opinion is stored separately from the record, in `corrections/`, and never inside the record of the submitter.
3. The index may change at any time. A record is never silently removed from it. A removal is a removal with a reason and a date, and the record itself stays in the repository.
4. The reviewer states what the reviewer checked. The reviewer never states that an independent adoption happened, because the reviewer is not the adopter.

## The reviewer states this and nothing more

```
SCHEMA_VALIDATION=MATCH
RECORD_INTEGRITY=MATCH
INDEX_UPDATED=MATCH
```

These are states of the record and of the process. A reviewer who wants to state an independence judgement writes it in the reviewer's own note, where it is clearly the reviewer's judgement and not a fact about the record.

## The three identifiers

| Field | What it names |
| --- | --- |
| `observation_id` | the observation, uniquely inside the registry |
| `contributor_id` | the identity the contributor declares for themselves |
| `execution_id` | one actual execution |

One person may perform many executions. One execution may be reviewed by many observers. The three are not merged into one, because merging them makes it impossible to say whether a second record is a second observation, a second run, or a second author.

## The two grades, and what raises a record from one to the other

**P3** is an observation of a session. It requires: the public source of every material, the full commit, the time of the run, the environment, the commands, the output, the failures, and the digest of the record.

**P4** is a reproduction by a person outside this project. It requires: a real human participant, no project role on the publisher side, materials obtained by the participant, execution on infrastructure the participant controls, the raw run record kept, a verifiable result, and a disclosure of the relationship and of any interest.

The three conditions are recorded apart, because they fail apart:

- **identity** — who the contributor says they are. A declaration, never certified here.
- **environment independence** — whether the machine belongs to the publisher. Raised by evidence, never by assertion alone.
- **execution authenticity** — whether the run reflects something that happened.

An AI session may assist a human engineer, and its record is still P3. **A record of an AI execution is never a human adoption.** P4 needs a human who is responsible for it.

Even a complete set of evidence raises the checkability of a claim and never turns it into a certified identity.

## If the task cannot be completed without internal material

Stop there and file a record that says so. That record is worth more than a record that reached a result by using something nobody else can reach.
