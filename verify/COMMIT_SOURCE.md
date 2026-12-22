# Two commit roles: contract source and release source

A commit names a tree of code. Two commit ROLES are used in this project, and
evidence about one role must never be presented as evidence about the other.
This document fixes their meaning. It makes no claim about engineering
validity, physical safety, regulatory compliance or the trustworthiness of any
publisher or identity.

The two roles are **distinct by definition**, but the two hashes are **not
required to differ**. Round 27 wrongly required `contract_source_commit` and
`release_source_commit` to name different objects. A later release may contain
the contract, the full release source tree and the publication manifest in a
single commit; that is a legitimate one-commit release. Round 28 removes the
forced-difference rule and validates the separation of roles instead.

## The two roles

| field | meaning | declared in |
| --- | --- | --- |
| `contract_source_commit` | the commit whose tree holds the canonical rule contract; contract version governance fetches the contract from here | `standards/public-risk-rule-contract.lock.json:canonical_commit` |
| `release_source_commit` | the complete source-tree commit the published package and the remote replay were built from | `release-manifest.json:release_commit`, `source-tree-manifest.json:source_commit`, `replay-result.json:release_commit` |

In this release they are different commits:

```
contract_source_commit   553ab082...   (contract content)
release_source_commit    eea8846a...   (published source tree and replay)
```

## Why the roles are recorded separately

When a contract is published before a pointer update, two commits appear.
The first commit contains the new contract. A later commit updates the
pointers and is the tree from which the final package is built. The contract
came from the first; the package came from the second.

Evidence about the first role does not transfer to the second. A contract
version check that fetches the contract from the contract source says nothing
about which source tree the package was built from. A source-tree manifest that
binds the release source says nothing about where the rule contract text was
read from. The map records both roles, names what each proves and what it does
not, and refuses a declaration that cross-attributes them.

## Four-state verdict for the role separation

| condition | status |
| --- | --- |
| two different commits, each source correctly attributed and no cross-attribution | MATCH |
| one commit carrying both roles, explicitly declared `same_commit_carries_both_roles=true` and confirmed by the lock and by all three release records | MATCH |
| the two fields swapped, evidence attributed across roles, or a declaration contradicted by the records | MISMATCH |
| a declaring record cannot be obtained or verified | INDETERMINATE |
| a commit value is not a supported 40-hex object name | BLOCKED |

An equal-hash pair with no dual-role declaration is MISMATCH, not a silent
acceptance. A dual-role declaration on a pair of different hashes is also
MISMATCH. Removing the forced-difference rule does not weaken attribution: it
only stops rejecting a legitimate one-commit release.

## What MATCH means here

`commit_source_mapping_status=MATCH` means only this:

- both commit fields are present and are full 40-hex digests;
- the contract source agrees with the contract lock;
- all three records that restate the release source agree with one another
  and with the map;
- the two roles are declared separate and evidence is not attributed across
  them;
- if the two hashes are equal, the single dual-role declaration is present and
  confirmed by the lock and all three release records.

It is not a verdict on any transparency log, any time stamp, any publisher or
any engineering property. MATCH never replaces `engineering_validity`, which
stays `NOT_JUDGED`, or `review_status`, which stays `NOT_REVIEWED`.

## Three status layers (round 29)

A record-level MATCH must not be restated as an object-content verification.
The result therefore names three independent layers:

| field | what it reports | value in this tool |
| --- | --- | --- |
| `commit_source_record_status` | the declaring records agree with the map and with one another | MATCH here when the records are consistent |
| `commit_object_retrieval_status` | the git objects were actually obtained | INDETERMINATE (no object fetch) |
| `commit_role_content_status` | the tree contents were checked against the claimed roles | INDETERMINATE (no tree inspection) |

This tool reads commit fields from records and never fetches a git object, so
the two object layers stay `INDETERMINATE`. When both fields name one commit
and `same_commit_carries_both_roles=true`, the record layer may be MATCH, but
that only means the records declare the dual role. It does not prove the
commit tree actually contains both the contract and the release source. Only
a verifier that fetches the object and inspects the tree may raise those
layers; a real content contradiction would be MISMATCH. No such verifier is
part of this offline tool.

## No digest cycle

The map is an appended record. It reads commit fields from the records above
but is not itself listed in the publication manifest, the artifact list or the
source-tree manifest. It is not an input to any digest it names, so attaching
it cannot change the objects it describes.

## How to run

```
python tools/verify_commit_source.py
python tools/verify_commit_source.py --json
```

The tool uses only the Python standard library. It reaches no network,
installs nothing, reads no credential and sends no credential.
