# Simulation platform public-interface study (OVC-14, requirements only)

This document studies the public conclusion-level data contract between
OceanVerify and a future Marine Engineering Simulation & AI Collaboration
Platform. It is a requirements and interface study only: no implementation
module, no adapter, no new algorithm and no new verification gate is created
here.

## Public conclusion-level fields

The simulation side may consume only the following published fields:

| Field | Meaning |
|---|---|
| `condition_id` | Public operating-condition identifier |
| `model_version` | Published model version label |
| `simulation_task_id` | Public identifier of the simulation task |
| `output_metrics` | Whitelisted conclusion-level metric labels and values |
| `result_summary` | Short public statement of the result |
| `reproduction_record_ref` | Reference to a filed observation or reproduction record |
| `verification_status` | One of the four declared states: `MATCH`, `MISMATCH`, `INDETERMINATE`, `BLOCKED` |

Digests and public addresses may accompany these fields so that a consumer can
independently check where a statement came from. Every field is optional from
the simulation side's point of view; nothing obliges a participant to supply
material beyond the public layer.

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
model, the safety of a structure or compliance with a regulation. A
`MATCH` in the public interface states that declared public outputs were
reproduced in the stated environment; it is not an engineering validity
verdict. The fixed fields `ENGINEERING_VALIDITY`, `TRUST_VERIFICATION_STATUS`
and `PUBLISHER_TRUST` remain `NOT_JUDGED`, and `review_status` remains
`NOT_REVIEWED`.

## Next step

Only after external adoption evidence is filed may this contract be reviewed
for interface design. Implementation remains out of scope for the stability
phase.
