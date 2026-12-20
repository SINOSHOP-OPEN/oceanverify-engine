# Public Verification for External Engineers

OceanVerify publishes a **method layer** only. You can reproduce the public
checks, inspect the evidence format and report disagreements. You do not need,
and will not receive, any protected engineering parameter.

## Public scope

| Published | Never published |
| --- | --- |
| Generic risk-form categories and exclusion boundaries | Project-specific fingerprints, ratios, control laws, calibration values |
| Canonical JSON and digest algorithm | Core model implementation |
| Synthetic fixture and mutation corpus | Real engineering input data |
| Conformance payload and result digests | Private execution records and environments |
| Release integrity summaries | Credentials and private keys |
| Method description and verification boundary | Implementation-level engineering detail |

## One command

```bash
python tools/verify_public.py
```

It runs the gate, contract conformance, version governance, fixture baseline,
tool integrity, three-layer conformance comparison and negative tests. A clean
run ends with `PUBLIC_VERIFICATION=PASS`. Use `--with-release` to replay a fixed
release archive from a clean out-of-repository directory.

## Evidence you can reproduce

- `reports/release/conformance-payload.json` — identical in both repositories;
  contains per-case outcomes and detected categories, never fixture text.
- `reports/release/execution-attestation.json` — per repository; records source
  commit, detector version and environment identity. It is not supposed to be
  byte-identical across repositories.
- `reports/release/replay-result.json` — third-party replay conclusion using
  `MATCH`, `MISMATCH`, `INDETERMINATE` or `BLOCKED`.

## How to report a disagreement

Open an issue with:

1. repository and commit SHA;
2. the exact command and Python version;
3. the case id from the payload, not raw private data;
4. observed outcome and expected outcome;
5. whether the difference is reproducible on a clean checkout.

Do not paste protected parameters, real project inputs or internal environment
details into an issue. The maintainers will ask for private evidence through a
controlled channel only if it is genuinely required.

## Integrity boundary

A matching digest proves byte identity, not behavioural identity. Behaviour is
verified separately by the shared corpus, the mutation corpus and the
three-layer comparison. A missing baseline or an unreachable canonical source
is reported as `INDETERMINATE` or `BLOCKED`, never as success.

HMAC, where used, is a symmetric message-authentication mechanism. It is not
an asymmetric digital signature.
