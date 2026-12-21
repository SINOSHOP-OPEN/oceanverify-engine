<!-- locale: en -->
> English is the reference version on GitHub. 简体中文版本: https://gitee.com/SINOSHOP-OPEN/oceanverify#readme


<!-- section:hero -->
# OceanVerify - Engineering Verification Framework

A deployable, executable reference implementation for traceable engineering verification. It provides a versioned standard, machine-readable records, a Python verification engine, traceability checks, SHA-256 evidence manifests, tests and continuous integration. This repository is the implementation layer of the SINOSHOP OceanVerify system; the policy layer is SINOSHOP-OPEN/oceanverify. Both share the same method axioms and serve different roles: this repository runs and publishes executable evidence, the policy layer declares the standard.

<!-- section:boundary -->
## Important boundary

A passing software test is not proof of physical validity, structural safety, regulatory compliance or fitness for service. The E axis and the P axis are separate dimensions and are never added, averaged or collapsed into one score. No physical model is attached. Implementation-layer parameters, material formulations, control laws and calibration values are out of scope for this public repository and are never published here. A PASS produced here is scoped to code, configuration, declared inputs and evidence hashes. It is not an engineering acceptance certificate.

<!-- section:documentation -->
## Documentation

| Topic | Resource |
|---|---|
| Verification policy | https://sinoshop.org/oceanverify/ |
| Public method case | https://open.sinoshop.org/beidou7-opensource/ |
| Verification standards | standards/ |
| Machine-readable schemas | schemas/ |
| Python engine and CLI | oceanverify/ |
| Adapter contract | standards/adapter-contract.md |
| Independent replay contract | standards/replay-contract.md |
| Public audit and evidence assurance | standards/public-audit.md |
| Cross-repository risk rule contract | standards/public-risk-rule-contract.json |
| Shared conformance corpus | tests/contract-fixtures/ |
| Bilingual single source | docs/i18n/content.yaml |
| Release history | standards/CHANGELOG.md |

<!-- section:ovc11_evidence -->
## Independent reproduction and long term preservation of the transparency log

The publication record is a pointer. The offline proof bundle holds the whole evidence of one publication, so that a reader can check it without the network and without trusting the publisher: the entry of the transparency log, the Merkle path of that entry, the signed checkpoint, the public key of the log, the certificate and the signature of the publisher, the state of the log at the moment of the publication, a consistency proof between the two states, and time stamps of a third party over the anchor and over the key of the publisher.
- The bytes of the anchor stay outside the bundle: they live in the archive that the anchor describes and the reader supplies them.
- The consistency proof is recomputed by the reader and is never read from a field of the bundle. A bundle that names a format the reader does not know is BLOCKED; a consistency proof that cannot be checked is INDETERMINATE.
- The monitoring record keeps four states apart: a normal append, a log that cannot be reached, a log whose consistency cannot be verified, and a detected divergence. A log that cannot be reached is not a log that was attacked.
- The witness status names the operator of every channel: two channels of one operator are not two witnesses, and the status stays NO_INDEPENDENT_WITNESS_AVAILABLE until an observer outside that operator records an observation of its own.
- The registry of the keys of the publisher records the channels of the fingerprints, the handover statements of a rotation and the revocations. The trust of the publisher stays NOT_JUDGED.
- The third-party reproduction registry still holds no external record. The project publishes the tools and the guide and does not write into it.
- - The trust roots of the bundle are compared with digests that were fixed before the bundle arrived. A file that travels with the bundle is not a trust root: the key of the log and the certificates of the time stamp authority are checked against digests that a reader fixes beforehand. The address that serves the key of the log belongs to the operator of the log, and the record says so instead of counting it as an independent source.

- The consistency proof is checked against the reference vectors of RFC 6962. The vectors are produced by an implementation written from the text of the standard, which shares no Merkle code with the checker, and they are published so that the checker can be compared with the standard and not only with itself.

- The states are kept apart. The total verdict says whether the material that travels with the bundle agrees with itself; the layers beside it name the questions that the total does not answer. The implementation scope is the software and the evidence. The log verification covers the two named checkpoints and not the rest of the log. The witness status stays NO_INDEPENDENT_WITNESS_AVAILABLE until an observer outside the operating domain of the log records an observation of its own. The preservation status is ONE_MIRROR_ONLY, because a second operator domain that holds the same bytes has not been established yet. The adoption status is AWAITING_EXTERNAL_INPUT: the project publishes the tools and the guide and does not write into the registry of the third parties.
Guide: verify/ANCHOR_PUBLICATION.md. Entry point: python verify/anchor_bundle.py --bundle reports/release/anchor-publication --anchor /path/to/external-anchor.json
- Round 25: a reader fixes the trust roots before the bundle arrives, from the addresses named in verify/TRUST_ROOT_BOOTSTRAP.md. Four questions stay apart: digest match, source availability, operator domain and independence. Several addresses of one operator are not several roots, and the publisher does not write a reader's observation.
- The vectors of RFC 6962 are now also compared with vectors produced by an implementation maintained outside this project (verify/external-reference/). That comparison found and corrected a real defect: the published roots had been computed from double hashed leaves. Code independence is not an audit and no third party has reviewed the vectors.
- A second preservation domain is prepared on Zenodo, operated by CERN. It is not a witness of the log. Until a record with a DOI exists, PRESERVATION_COMPLETENESS stays INDETERMINATE. Each mirror keeps the time of its last successful retrieval and last verification; MIRROR_A=MATCH is not a guarantee of future retrieval.
- Six assurance answers are displayed beside the four state total verdict: publication implementation, observed checkpoint consistency, global log consistency, preservation completeness, independent adoption and overall assurance. An overall INDETERMINATE does not say that the completed software failed.

<!-- section:version_compatibility -->
## Version and compatibility

OceanVerify uses separate version identifiers for four purposes: the engine release, the normative standard, the machine-readable schema and the source-code commit. Compatibility is determined by published rules, not by matching version numbers. Every verification record must identify the engine version, applicable standard, schema version and source revision.

<!-- section:core_concepts -->
## Core concepts

Execution state: NOT_RUN, QUEUED, RUNNING, COMPLETED. Outcome: PASS, FAIL, BLOCKED, REVIEW_REQUIRED, NOT_APPLICABLE. The E axis is engineering verification maturity E1 to E5. The P axis is evidence maturity P1 to P5. PASS is an outcome generated only after required checks succeed. BLOCKED means the declared verification cannot validly be evaluated. An independent review is a separate record and is never inferred from author tests.

<!-- section:registered_projects -->
## Registered projects (public-verifiable facts only)

| ID | Evidence nature | Physical validation |
|---|---|---|
| BEIDOU7 | method-layer boolean replay over judgment-matrix rows, not a physical field simulation | not established by this case |
| SINOSFT | program verification, assertion and script replay | not established by these assertions |
| SINOTIDE | program verification, hydraulic and energy assertions | not established by these assertions |
| SINOPORT | manifest claim only, not measured and excluded from measured totals | not established |

Names and entry URLs are reproduced verbatim from the public policy-layer registry. A manifest claim that disagrees with a measured count is labelled unverified and excluded from the measured total.

<!-- section:publication_integrity -->
## Publication integrity and bilingual source

The two platform README files are generated from one bilingual source, docs/i18n/content.yaml. The GitHub root README is English; the Gitee root README is Simplified Chinese. Each links to the other language. Five publication gates check language declaration, natural language, section structure, protected technical facts and the actually published remote content. Protected facts, status enums, versions and engineering boundaries are emitted from structured sources and are never altered by translation.

<!-- section:public_verification -->
## Public verification for engineers

Method and evidence boundary: docs/public-verification.md. One command: python tools/verify_public.py; add --with-release for clean-room replay. Conformance evidence is split in two: the conformance payload must be identical in both repositories, while the execution attestation records each repository's execution identity and must not be byte-identical. Missing or unreachable evidence is reported as INDETERMINATE or BLOCKED, never as success. Release integrity statuses are MATCH, MISMATCH, INDETERMINATE and BLOCKED; they describe software and evidence only, never physical validity, structural safety or regulatory compliance.

<!-- section:third_party_reproduction -->
## Third-party independent reproduction

A verifier holding no internal credential, no internal environment and no internal report can independently obtain the published archive, check an anchor that originates from OUTSIDE the archive, and reproduce the public decision results. Entry point: verify/reproduce.py, standard library only, no installation is required and no credential is read or sent. Guide: verify/REPRODUCE.md. Anchor schema: verify/anchor.schema.json, fourteen bindings in two independent sources: the reproduced content (source repository, commit, archive digest and content tree digest) and a pinned evidence baseline (baseline repository, commit, content tree digest and the per-file tree manifest), plus the four published record digests and the publisher identity. The content tree digest is computed under a fixed rule (OV-CONTENT-TREE-1): paths are normalized, the endpoint-specific archive root is stripped, links and path traversal are refused, so the value does not depend on the download endpoint or the compression variant. The published per-file tree manifest (OV-TREE-MANIFEST-1) locates a difference file by file. Bundle integrity is checked by tools/verify_reproduce_integrity.py against verify/reproduce-manifest.json; cross-repository identity is checked by tools/verify_reproduce_mirror.py. Statuses are MATCH, MISMATCH, INDETERMINATE and BLOCKED. A MATCH states that the recomputed digests agree with the verifier-supplied anchor; it is not an audit opinion, not an engineering validity statement, not a safety claim and not an attestation of the publisher.

<!-- section:anchor_publication -->
## Public publication of the external anchor

An external anchor kept inside the archive it describes is self-declared: a single editor can rewrite the anchor and the published records together, and the files still agree with each other. The anchor of a release is therefore published outside that archive, in two halves that carry different weight. The carrier is a public HTTPS object store that holds the bytes of the anchor. It is a retrieval path, and the trust of the publication does not rest on it. The transparency log is a public append only log operated independently of the publisher. It holds an entry that commits to the digest of the anchor, that carries the publisher signature, and that carries the time the log gave the entry. It also publishes a signed checkpoint, so the time of the publication is verifiable and the entry cannot be rewritten unnoticed. Entry point: verify/anchor_publication.py, standard library only, no installation is required and no credential is read or sent. Guide: verify/ANCHOR_PUBLICATION.md. Schema of the publication record: verify/anchor-publication.schema.json. The record of this repository: reports/release/anchor-publication.json. The published public key of the publisher: reports/release/anchor-publisher-public.pem. Bundle integrity is checked by tools/verify_anchor_publication_integrity.py against verify/anchor-publication-manifest.json, cross-repository identity by tools/verify_anchor_publication_mirror.py. The tree head of the log moves as entries are added, so it describes the moment of the publication and is never a binding; the index of the entry, the integration time, the identifier of the log and the digest of the anchor are the bindings. Statuses are MATCH, MISMATCH, INDETERMINATE and BLOCKED. A MATCH states that the anchor bytes, the entry of the log, the publisher signature and the signatures of the log agree with each other; it is not an audit opinion, not an engineering validity statement, not a safety claim and not an attestation that the publisher is trustworthy.

<!-- section:provenance -->
## Provenance

Framework baseline: OceanVerify reference implementation under a permissive open license. Public fact source: the SINOSHOP-OPEN/oceanverify public registry. Ownership and contributor attribution follow the SINOSHOP open collaboration agreement; original authors retain their rights.

## Version

Engine release V1.2.9 - policy release V2.8 - contract 3.0.0.

## Protected facts

<!-- BEGIN PROTECTED FACTS - generated, do not edit -->
E levels: E1, E2, E3, E4, E5
P levels: P1, P2, P3, P4, P5
Execution states: NOT_RUN, QUEUED, RUNNING, COMPLETED
Outcomes: PASS, FAIL, BLOCKED, REVIEW_REQUIRED, NOT_APPLICABLE
Replay statuses: MATCH, MISMATCH, INDETERMINATE, BLOCKED
Boundary: No physical model is attached.
Boundary: A PASS is scoped to code, configuration, declared inputs and evidence hashes; it is not an engineering acceptance certificate.
Boundary: A passing software test is not proof of physical validity, structural safety or regulatory compliance.
<!-- END PROTECTED FACTS -->
