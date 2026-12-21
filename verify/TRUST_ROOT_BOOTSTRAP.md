# Obtaining a trust root without taking it from the publisher

A file that travels with a bundle is not a trust root. The key and the
certificates in a bundle can agree with each other and still belong to somebody
else. A reader fixes a trust root **before the bundle arrives**, from an address
that the publisher does not operate, and then compares the bundle with that
fixed value.

This guide is for a reader who wants to do that. It uses no secret, asks for no
account and installs nothing. The reader's own observation stays with the
reader: this project does not write it and does not ask to receive it.

## What the four questions are

One word must not carry four different answers. Keep them apart:

| Question | Field | What it says |
| --- | --- | --- |
| Does the object match a digest fixed beforehand? | `TRUST_ROOT_DIGEST_STATUS` | Integrity of the object |
| Was the source reachable when it was asked? | `TRUST_ROOT_SOURCE_AVAILABILITY` | Availability of the source |
| Who operates the source? | `TRUST_ROOT_OPERATOR_DOMAIN` | Operational domain, not a verdict |
| Has an independent party certified the root? | `TRUST_ROOT_INDEPENDENCE_STATUS` | Identity trust, not integrity |

A MATCH of the first field does not raise the value of the fourth. Several
addresses of one operator raise availability, not independence.

## The Rekor log key

The digest that this project fixes is the SHA-256 of the DER of the subject
public key information:

```
c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d
```

The key hint is `3235003754`. Two public addresses serve the key:

1. The Sigstore TUF repository. Find the signed targets metadata, read the
   `sha256` in `signed.targets["rekor.pub"].hashes`, and fetch the target at
   `https://tuf-repo-cdn.sigstore.dev/targets/<sha256>.rekor.pub`. The address
   is derived from the digest, not from a publisher's file.
2. The Rekor public key endpoint at
   `https://rekor.sigstore.dev/api/v1/log/publicKey`.

Both addresses are operated by Sigstore, the operator of the log. They are two
paths to one root, not two independent roots. Compute the SHA-256 of the DER of
the subject public key information of the object you obtained and compare it
with the digest above. Write the result into **your** record, with the address
and the time at which you obtained it.

## The time stamp authority root

The root certificate of freeTSA is fixed by the SHA-256 of its DER:

```
a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc
```

The leaf certificate is fixed separately:

```
32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc
```

The authority publishes both at `https://freetsa.org/files/cacert.pem` and
`https://freetsa.org/files/tsa.crt`. The authority is not the publisher of the
anchor, but the reader still has to fix the digest before the bundle arrives.

## Reading the record in this repository

`reports/release/trust-root-bootstrap.json` names the fixed digests and the
addresses from which a reader can obtain the objects. It is a convenience. It
is not the reader's trust root, and the section for third party observations is
left empty on purpose:

```
python tools/verify_trust_root_bootstrap.py
```

The tool checks that the digests named there agree with the digests in
`reports/release/trust-roots.json`, that each root names an operator domain,
and that nobody has written an observation on behalf of a reader. It does not
use the network. Source reachability is a separate check:

```
python tools/verify_anchor_bundle.py --trust-roots reports/release/trust-roots.json
```

Keeping these two commands apart is deliberate. A source that is unreachable
today does not change a fixed digest, and a digest that matches does not make
its source independent.

## What this guide does not claim

- It does not claim that a third party has audited the log, the authority or
  this project.
- It does not claim that the publisher is trustworthy. The publisher identity
  is checked as a key only.
- It does not turn two addresses of one operator into two trust domains.
- It does not decide engineering validity, physical safety or regulatory
  compliance.

Status remains `MATCH / MISMATCH / INDETERMINATE / BLOCKED`. This is a software
and evidence layer guide. It never uses `PASS`.
