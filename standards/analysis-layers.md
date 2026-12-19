# Analysis Layers Contract (OVE-14, OVE-15, OVE-16, OVE-18, V1.2.6)

These layers are generic public method interfaces. They accept only public
references, declared assumptions and whitelisted summaries. No real project
model, engineering parameter, calibration value, control rule, grid, time step,
solver-specific setting or private result is accepted or published. Every
public report starts at `review_status=NOT_REVIEWED` and never emits a PASS
verdict of its own. Missing data is reported as `NOT_AVAILABLE`.

## OVE-14 uncertainty analysis — `oceanverify/uncertainty/`

Record fields: `analysis_id`, `schema_version`, `source_reference`, `method_id`,
`assumptions`, `input_reference`, `output_reference`, `correlation_policy`,
`limitations`, `review_status`.

Allowed methods: `INTERVAL_ANALYSIS`, `RANDOM_SAMPLING`,
`SENSITIVITY_ANALYSIS`, `SCENARIO_COMPARISON`.

- `validate_uncertainty(record)` rejects unknown keys, private or forbidden
  fields, empty assumptions and non-`NOT_REVIEWED` status.
- `correlation_policy` requires an explicit `mode` and `statement`. When the
  mode is `NOT_DECLARED`, `analyze_uncertainty(adapter, record)` returns
  `NOT_EVALUATED` without invoking the adapter — independence is never assumed.
- `analyze_uncertainty(adapter, record)` calls the public `adapter.analyze(record)`
  and copies only whitelisted summary keys: `lower_bound`, `upper_bound`,
  `nominal`, `interval_width`, `sample_count`, `sensitivity_rank`,
  `scenario_labels`, `scenario_deltas`, `conclusion`. Adapter exceptions and
  private fields in adapter output yield `BLOCKED` with an empty summary.
- `create_uncertainty_report(result)` emits a whitelisted public report with
  `verification_scope=PUBLIC_METHOD_ANALYSIS`.

## OVE-15 convergence study — `oceanverify/convergence/`

Record fields: `study_id`, `schema_version`, `discretization_axis`,
`level_references`, `observable_ids`, `comparison_method`,
`acceptance_rule_reference`, `source_revision`, `limitations`, `review_status`.
`comparison_method` is `OBSERVABLE_DIFFERENCE_RATIO`.

- `compare_levels(results, policy)` consumes public level results
  (`observable_id`, `level_id`, `value`) and a policy with exactly
  `policy_version`, `method` and positive `max_difference_ratio`. At least
  three levels per observable are required; duplicate entries, inconsistent
  observable level sets, non-finite values and degenerate zero reference
  differences yield `INSUFFICIENT_DATA` or `INCOMPARABLE`.
- `classify_convergence(result)` returns one of `CONVERGED`, `NOT_CONVERGED`,
  `INSUFFICIENT_DATA`, `INCOMPARABLE`, `NOT_EVALUATED`.
- `create_convergence_report(record, comparison, classification)` emits a
  public report with `verification_scope=PUBLIC_CONVERGENCE_STUDY`.
- Numerical convergence applies only to the declared observable and acceptance
  rule reference; it is not a physical validation.

## OVE-16 multi-model cross-validation — `oceanverify/cross_validation/`

Record fields: `comparison_id`, `schema_version`, `model_a_reference`,
`model_b_reference`, `input_digest`, `output_digests`, `comparison_policy`,
`independence_declaration`, `limitations`, `review_status`.

- `validate_model_pair(record)` requires two distinct model references, output
  digests keyed by both references, a policy (`DIGEST_EQUALITY` or
  `RESULT_CLASS`) and an independence declaration with `status`, `basis`,
  `shared_data_sources` and `shared_assumptions`. Declaring independence while
  listing shared sources is rejected; declaring shared inputs requires at least
  one disclosed item.
- `compare_models(model_a, model_b, policy)` compares only public metadata:
  reference, version, output digest and optional result class. Same reference
  yields `INCOMPARABLE`.
- `classify_agreement(comparison)` returns `AGREE`, `DISAGREE`,
  `NOT_COMPARABLE` or `NOT_EVALUATED` together with the boundary flags
  `agreement_does_not_establish_correctness` and
  `disagreement_does_not_select_model`.
- `create_cross_validation_report(record, comparison, classification)` refuses
  to record an evaluated comparison when independence is `NOT_DECLARED`.
  `verification_scope=PUBLIC_CROSS_MODEL_COMPARISON`.

## OVE-18 automated dashboard — `oceanverify/dashboard.py`

`build_dashboard_record(readings)` accepts only these fields:
`VERSION`, `source_commit`, `ci_status`, `test_summary`, `gate_summary`,
`schema_version`, `traceability_summary`, `evidence_id`, `artifact_sha256`,
`signature_status`, `replay_status`, `review_status`, `verification_scope`,
`checked_at`.

Nested summary keys are limited to `total`, `passed`, `failed`, `blocked` for
`test_summary`; `status`, `passed`, `total` for `gate_summary`; and `claims`,
`requirements`, `models`, `tests`, `evidence`, `runs`, `reviews`, `status` for
`traceability_summary`. Unknown keys are dropped, absent or rejected values
become `NOT_AVAILABLE`, and path-like or private-looking strings are never
displayed. Private model inputs/outputs, engineering parameters, calibration
values, control rules, internal paths, keys, raw logs, internal workflow states
and unmeasured statistics are excluded. The dashboard record has exactly the
fourteen whitelisted fields and no verdict field.

## Boundary declarations added in V1.2.8

- **OVE-14**: the output is a method-layer analysis record only. It does not
  quantify real engineering uncertainty; undeclared correlation still returns
  `NOT_EVALUATED` and never invokes the adapter.
- **OVE-15**: meeting the declared numeric convergence criterion does not mean
  the model is physically correct, does not mean the structure is safe and does
  not establish regulatory compliance.
- **OVE-16**: `AGREE` and `DISAGREE` are comparison results only and are never
  rewritten as a model being correct or wrong. When shared data sources or
  common assumptions are not explicitly disclosed, the models must not be
  described as independent.
- **OVE-18**: `source_commit` and `checked_at` are declared snapshot fields;
  missing values show `NOT_AVAILABLE` and freshness is never asserted by the
  record itself. Unreviewed run logs are not displayed.
