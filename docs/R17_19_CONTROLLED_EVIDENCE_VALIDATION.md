# R17.19 — Controlled evidence validation

## Purpose

R17.19 adds a reproducibility stage to the existing R17.18 autonomous infrastructure assessment. It asks whether a small, explicitly supported set of previously recorded signals can be observed again in fresh read-only evidence for the same registered asset. It is not an exploit framework and does not assert impact.

## Workflow

1. The operator previews the complete registered asset inventory and the v3 module profile.
2. The operator accepts the exact authorization hash, scope, exclusions and asset/module digest.
3. The existing R17.2 engine creates per-asset jobs and requires independent reviewer approval.
4. The R17.18 coordinator revalidates authorization, expiry, scope, asset inventory and immutable acceptance before each step.
5. The existing read-only HTTP/API baseline runs where applicable.
6. `r17.19.evidence_validation` loads only findings and observations bound to the same `project_id` and `asset_id`.
7. Supported check IDs are compared against fresh observations. Every assessment is hashed and returned in the job result.

## Assessment semantics

- `signal_reproduced`: the same supported check ID was observed in the fresh bounded evidence.
- `not_reproduced_in_this_run`: a supported check ID was not seen during this run. This is not a false-positive determination.
- `specialist_validation_required`: the finding does not have a safe generic reproducibility rule in this release.

An observed open service is recorded as `service_exposure_observed`, not as a vulnerability. A reproduced signal is not proof of exploitability, unauthorized access, data access or business impact.

## Data integrity and isolation

Each candidate assessment includes an SHA-256 digest over its canonical structured evidence. Database queries filter by exact project and asset IDs. No finding status or remediation lifecycle field is changed. The adapter is deterministic and consumes no user-supplied commands, paths, URLs or payloads.

## Explicit exclusions

No credential attempts, authentication bypass, exploit payloads, SQL injection tests, fuzzing, file writes, configuration mutation, persistence, stealth/evasion, lateral movement, destructive testing or data extraction are performed. Database and identity provider live checks remain separately permission-gated. Container image SBOM/CVE analysis and effective cloud/Kubernetes IAM evaluation remain future work.

## Verification

The R17.19 test batch covers exact-asset filtering, signal reproduction, non-reproduction semantics, specialist fallback, service-exposure classification, SHA-256 generation, no finding status mutation, coordinator acceptance and API route registration. Regression suites for R17.2, security boundaries, R8 infrastructure and R10 identity were run separately. See `R17_19_TEST_REPORT.md` and `BUILD_STATUS.md`.
