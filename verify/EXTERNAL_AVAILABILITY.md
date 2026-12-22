# External availability review and resource classification

Round 30 added a single read-only observation record
(`reports/release/external-availability.json`). Round 31 clarifies how its
items must be interpreted, without adding a monitoring platform, raising the
check frequency or extending the tool set.

## Two classes of public address

| Class | Examples | Digest rule |
| --- | --- | --- |
| `fixed_content` | published anchor bytes, historical proof packages, fixed certificates, a log entry addressed by leaf hash | byte-level SHA-256 comparison is meaningful **only** against an independently fixed baseline |
| `dynamic_content` | current API state, latest TUF metadata, dynamic indexes, policy pages, service landing pages | no historical SHA-256 baseline; must not be judged by a fixed-file digest rule |

For a fixed-content item the recorded `observed_sha256` is a fact about that
retrieval. Without an independently fixed baseline the record does not claim
MATCH or MISMATCH. For a dynamic item `digest_comparison_applicable` is
`false` and the SHA-256 is only an observation fingerprint: a legitimate
operator update must not be misreported as a MISMATCH.

Where available, a dynamic item records its resource type, observation time,
HTTP status, retrieved structure, conformance to an expected structure, and a
version or validity period. Statements that were not actually verified are
written as "not asserted", never filled in.

## Reading an outcome

| Observation | Reasonable reading |
| --- | --- |
| HTTP 200 and fixed digest equals baseline | MATCH |
| HTTP 200 and fixed digest differs from baseline | MISMATCH |
| HTTP 502 | INDETERMINATE (current observation path unavailable) |
| DNS/TLS connection failure | INDETERMINATE (availability undetermined) |
| resource returns a challenge page | not a successful retrieval of the raw resource |

Proxy-tunnel errors, network egress problems and target-service faults are
different causes and are not collapsed into `MIRROR_FAILED`.

## What the review does not prove

Eight retrievable and two INDETERMINATE items describe one observation only.
They do not prove long-term preservation, do not declare a mirror lost, do not
establish a second preservation operator domain, and say nothing about global
transparency-log consistency. Existing acceptance states in
`preservation-mirrors.json` and `trust-roots.json` are not promoted or demoted
by this record. A later successful retrieval is a new observation, never a
copy-forward freshness claim.

## Adoption entry check (round 31)

`reports/release/adoption-entry-review.json` records a read-only check that the
third-party reproduction entry is reachable: the guide, the reproduction
script, its manifest and the existing integrity/mirror verifiers. No new tool
is introduced. The check does not produce, fill in or simulate a third-party
result; `OVC-11C` remains `AWAITING_EXTERNAL_INPUT`.

This is an evidence-layer maintenance record. It makes no claim about
engineering validity, physical safety, regulatory compliance or publisher
trust.
