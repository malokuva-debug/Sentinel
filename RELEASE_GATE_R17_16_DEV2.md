# SENTINEL R17.16 DEV2 — Release Gate

Date: 2026-12-01
Version: 17.16.0-dev2

## Decision

**GO — controlled backend/API beta evaluation only.**

**NO-GO — full frontend installer, general availability, and production certification.**

The backend beta may be evaluated only with test or explicitly authorized assets, exact scope, explicit operator acceptance, independent reviewer approval, and the existing authorization checks. It is not an unrestricted exploitation service.

## Completed verification

| Check | Result |
|---|---:|
| R17.16 active validation | 15 passed |
| R17.2 unified execution | 26 passed |
| R17 security boundaries | 31 passed |
| R17.4 assessment orchestration | 10 passed |
| Migrations/scope/tool registry/platform/probe/process runner | 38 passed |
| R17.12–R17.15 AI runtime/orchestration/workflows | 28 passed + 5 subtests |
| R17.5/R17.7/R17.8/R17.9 | 58 passed |
| Total across isolated runs | **206 passed + 5 subtests** |
| Backend health smoke test | HTTP 200 / ok |
| Python compileall | PASS |
| Installer shell syntax | PASS |

The test batches were run independently. A monolithic complete suite did not finish within the environment's 120-second limit.

## Full-release blockers

1. `frontend/package-lock.json` is missing. The installer deliberately requires a lockfile and uses `npm ci`; do not weaken this reproducibility/security gate.
2. npm dependency installation timed out; no production frontend build exists.
3. Deploy doctor with `--require-frontend-build` returns not-ready for the missing lockfile.
4. Full suite, clean-host installer lifecycle, frontend browser E2E, live authorized lab assessment, and independent security review remain unverified.
5. Shared runner `pip check` reports an unrelated preinstalled `moviepy`/`pillow` conflict.

## Scope of backend beta

R17.16 DEV2 performs fixed, read-only web/API discovery against explicitly registered in-scope web assets. It does not provide exploit-chain validation, database compromise proof, wireless exploitation, or arbitrary-machine access. CORS and public documentation observations are leads, not confirmed vulnerabilities.

## Exit criteria for full GO

- Commit reviewed npm lockfile; `npm ci` and `npm run build` pass.
- Deploy doctor passes with frontend required.
- Clean-host install, service startup, backup/restore, upgrade and rollback pass.
- Full CI suite completes with no failures or timeouts.
- Authorized lab end-to-end test and independent security review pass.
