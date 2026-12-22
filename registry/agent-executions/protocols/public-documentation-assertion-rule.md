# Public documentation assertion rule

OVC-12. This is a rule about what a public document may say, and about what
has to exist behind what it says.

## The rule

> Any assertion in a public file that describes what the software actually
> does, what it can verify, what it refuses, how a status changes, or what
> the evidence guarantees must have a corresponding implementation basis, a
> repeatable test basis, or an explicit normative definition. A design intent
> must not be described as an implemented capability, and a single observation
> must not be described as a lasting guarantee.

## Why it exists

This project has already produced two kinds of failure that are not spelling
mistakes. They are a mismatch between a public technical contract and the
implementation behind it.

The first was a refusal that was documented but not implemented. A guide
stated that the tool refuses an anchor that lives inside the archive it
describes. The tool had no such check. It reported a mismatch with a
different finding. The document promised a guarantee the code did not make.

The second was a mode that was documented as reporting only and that still
enforced. A guide stated that the baseline directory mode reports the content
tree and does not enforce it, and the final binding comparison enforced it
anyway, so every run of that mode ended in a false mismatch.

Both survived because a document is not checked against the code. The rule
exists so that the check has a name and a place.

## The three kinds of assertion

| Kind | Example | What it needs |
| --- | --- | --- |
| Implementation behaviour | the program refuses a certain input | the implementation, and a test in both directions |
| Normative | an anchor may not attest to itself | a published rule and the check that enforces it |
| External fact | a service is available at the moment | a dated observation |

Not every sentence needs a test of its own. An explanation of a principle
does not. A design goal is written as a goal and not as a state that has been
reached. A safety claim states its scope. A statement about an outside service
carries the time at which it was observed.

## The four fields

Every assertion that matters carries these four.

```
claim_id
claim_type
evidence_reference
verification_method
```

`claim_id` is unique inside the registry of claims. `claim_type` is one of
the three kinds above. `evidence_reference` names the implementation file,
the test, or the dated observation. `verification_method` names the way the
claim is checked.

The claims live in `registry/agent-executions/claims/`. They are a registry,
not a test suite: they say which claim rests on what, so that a change in the
implementation can be matched against a claim that named it.

## How this stays out of form

Requiring a test number for every paragraph of a guide produces paperwork, not
assurance. The rule asks for five things and nothing more.

- Every verifiable behaviour assertion has evidence.
- Every important refusal has a negative test.
- Every status transition has a test.
- Every external fact has an observation time.
- Every claim that cannot be verified says so and says what it is instead.

The existing documentation gate and the existing test suite carry this rule.
The rule does not add a new gate, because a rule that needs its own gate is
a rule that can be bypassed.

## The boundary

A claim with evidence is not a guarantee of the outcome of a future run. It
states that the behaviour was observed or was implemented at a stated place,
at a stated time, against a stated commit. The four states stay four states,
and a test that passes does not become an engineering validity statement.
