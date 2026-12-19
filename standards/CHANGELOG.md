# Changelog

## 1.2.2 — 2026-12-19 (method-layer hardening)
- OVE-01: PASS requires consistent test statistics (total = passed+failed+blocked,
  passed = total).
- OVE-02: E2/E3/E4/E5 claims require matching evidence kinds (convergence,
  physical-check, directed traceability graph, R3 review).
- OVE-03: traceability validated as a directed stage-ordered chain.
- OVE-04: public gate scans additional text formats and self-checks the
  forbidden character; gate is not exempt.
- OVE-05: registry URL check clarified as string-consistency, not a live probe.
- `create_run_manifest()` no longer defaults to PASS; verdict is mandatory.
- All changes are software-rule hardening; no physical model, parameter,
  control law or private adapter content was added to this public repository.

## 1.2.1 — 2026-12-19 (SINOSHOP implementation layer)
- Repository renamed `oceanverify-engine`; established as the executable
  implementation layer alongside the public policy/site layer.
- Public registry now carries only `PUBLIC_VERIFIABLE_ONLY` fields with four
  project entries, public entries and measured counts sourced verbatim from the
  public policy-layer registry; removed internal development-status fields.
- Added `gate_public.py` public-layer gate and wired it into CI.
- README documents public boundary, project provenance and out-of-scope content.

## 1.2.0 — 2026-12-19
- Establishes separate E1–E5 and P1–P5 axes.
- Separates execution state from outcome.
- Defines five independent status dimensions.
- Adds Claim–Requirement–Model–Test–Evidence–Run–Review traceability.
- Adds R1/R2/R3 independent review roles.
- Adds hash verification, schema validation and release gates.
- Adds change-impact and stale-evidence rules.
- Provides Python reference implementation and CI tests.

## 1.1.0
- Prior public standard baseline; migrate records using an explicit project plan.
