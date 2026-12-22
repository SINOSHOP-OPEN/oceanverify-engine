# Two commit sources: contract and release

A commit names a tree of code. Two different commits are used in this
project, and they must not be treated as one. This document fixes their
meaning so that evidence about one is never presented as evidence about the
other. It makes no claim about engineering validity, physical safety,
regulatory compliance or the trustworthiness of any publisher or identity.

## The two sources

| field | meaning | declared in |
| --- | --- | --- |
| `contract_source_commit` | the commit whose tree holds the canonical rule contract; contract version governance fetches the contract from here | `standards/public-risk-rule-contract.lock.json:canonical_commit` |
| `release_source_commit` | the complete source-tree commit the published package and the remote replay were built from | `release-manifest.json:release_commit`, `source-tree-manifest.json:source_commit`, `replay-result.json:release_commit` |

In this release they are different commits:

```
contract_source_commit   553ab082...   (contract content)
release_source_commit    eea8846a...   (published source tree and replay)
```

## Why they are recorded separately

When a contract is published before a pointer update, two commits appear.
The first commit contains the new contract. A later commit updates the
pointers and is the tree from which the final package is built. The contract
came from the first; the package came from the second.

Evidence about the first does not transfer to the second. A contract version
check that fetches the contract from the contract source says nothing about
which source tree the package was built from. A source-tree manifest that
binds the release source says nothing about where the rule contract text was
read from. The map records both, names what each proves and what it does not,
and refuses a declaration that merges them.

## What MATCH means here

The status `commit_source_mapping_status=MATCH` means only this:

- both commit fields are present and are full 40-hex digests;
- the contract source agrees with the contract lock;
- all three records that restate the release source agree with one another
  and with the map;
- the two sources are declared distinct and the evidence is not attributed
  across them.

It is not a verdict on any transparency log, any time stamp, any publisher or
any engineering property. It never replaces `engineering_validity`, which
stays `NOT_JUDGED`, or `review_status`, which stays `NOT_REVIEWED`.

## No digest cycle

The map is an appended record. It reads commit fields from the records above
but is not itself listed in the publication manifest, the artifact list or
the source-tree manifest. It is not an input to any digest it names, so
attaching it cannot change the objects it describes.

## How to run

```
python tools/verify_commit_source.py
python tools/verify_commit_source.py --json
```

The tool uses only the Python standard library. It reaches no network,
installs nothing, reads no credential and sends no credential.
