# Simulation platform public-interface study (OVC-14/OVC-15, requirements only)

This document studies the public conclusion-level data contract between
OceanVerify and a future Marine Engineering Simulation & AI Collaboration
Platform. It is a requirements and interface review only: no implementation
module, no adapter, no new algorithm and no new verification gate is created
here. The seven-field contract below follows the field set proposed in the
round 34 independent review and is submitted for public contract review.

## Public conclusion-level fields (contract draft, review only)

| # | Field | Semantics | Type | Required | Unit / precision | Evidence and version notes |
|---|---|---|---|---|---|---|
| 1 | `verification_id` | Unique identifier of the OceanVerify public record | opaque ASCII string | Yes | No physical unit; exact string | Resolves to the filed public record; never an internal run identifier |
| 2 | `model_version` | Published model version label | opaque ASCII string | No | No physical unit; exact label | Version reference only; no model source, weights or parameters |
| 3 | `scenario_id` | Public operating-condition identifier | opaque ASCII string | No | No physical unit; exact string | Public condition label only |
| 4 | `metric_id` | Whitelisted conclusion-level metric label | whitelisted ASCII string | Yes when `result_reference` is present | No physical unit | Label only, not a raw measurement series |
| 5 | `result_reference` | Reference to a public result file or public data object | public URL or digest reference | No | Digest if present: 64-hex SHA-256 | Must resolve inside the published layer; no unpublished attachment |
| 6 | `evidence_anchor` | Public evidence anchor digest or reference | 64-hex SHA-256 or public URL | Yes | 64-hex SHA-256 when a digest | Reference to the published external anchor and its publication record |
| 7 | `verification_status` | Four-state declared conclusion | enum | Yes | Exact enum literal | One of `MATCH`, `MISMATCH`, `INDETERMINATE`, `BLOCKED`; never an engineering validity verdict |

Additional public digests and public addresses may accompany these fields so
that a consumer can independently check where a statement came from. Every
field is optional from the simulation side's point of view: nothing obliges a
participant to supply material beyond the public layer. Required flags above
describe the shape of a well-formed oceanverify-originated contract object,
not an obligation on external participants.

## Contract review dimensions (phase A)

Before any implementation is considered, the following dimensions require
public review:

- field semantics and naming stability;
- data types and allowed literals;
- required versus optional fields and conditional requirements;
- units and precision (all seven fields are non-physical identifiers, labels,
  references or enums; no physical quantity or tolerance is carried);
- version compatibility and unknown-field handling;
- evidence reference and anchor verification path;
- privacy and confidentiality boundary.

No endpoint, schema or adapter may be finalized until these dimensions have
been reviewed together with real external feedback.

## Boundary of the interface

The interface must never require OceanVerify to disclose:

- private structural parameters or internal geometry values;
- material formulation details;
- internal control mechanisms or tuning values;
- calibration data;
- core physical model source code.

If a request requires any of these, the correct response is a refusal to
supply that field and a statement of the boundary. No endpoint, schema or
future adapter may be designed around such a requirement.

## Scope of what OceanVerify can state

OceanVerify verifies evidence, digests, publication bindings and the
reproduction process. It does **not** prove the physical truth of a simulation
model, the safety of a structure or compliance with a regulation. A `MATCH`
in the public interface states that declared public outputs were reproduced
in the stated environment; it is not an engineering validity verdict. The
fixed fields `ENGINEERING_VALIDITY`, `TRUST_VERIFICATION_STATUS` and
`PUBLISHER_TRUST` remain `NOT_JUDGED`, and `review_status` remains
`NOT_REVIEWED`.

## Phases and the role of AI agents

- **Phase A — public interface contract review:** field semantics, types,
  optionality, units and precision, version compatibility, evidence
  references and the confidentiality boundary. This is the only active phase
  in OVC-15.
- **Phase B — P4 external adoption observation:** wait for a genuine external
  engineer record, observe whether a non-project person can understand the
  public contract, and adjust it from actual feedback.
- **Phase C — platform interface implementation:** requires a separate
  mandate, must not affect the frozen Engine V1.2.9, and must never carry
  engineering implementation parameters into the public interface.

AI agents may assist as simulation task execution tools, public-material
readers, automated test executors, evidence organizers and decision-support
tools. **An AI execution result never becomes independent witness evidence.**
A human engineer bears explicit responsibility for important engineering
decisions and for external reproduction results.

## Version trigger

See `standards/release-lifecycle.md`: adding this study requires no archive
repacking; changing an already-published contract interpretation does.
