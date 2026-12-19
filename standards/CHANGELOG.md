# Changelog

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
