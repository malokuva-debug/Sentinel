# SENTINEL AI R17.26 DEV1 — source manifest

- Version: `17.26.0-dev1`
- Baseline: cumulative R17.25 DEV1 source archive.
- Schema: 23; no migration.
- Added `backend/app/security_integrations_r1726.py`.
- Added `tests/test_security_integrations_r1726.py`.
- Added `docs/R17_26_DEPLOYMENT_BOUND_CONNECTORS.md`.
- Added `CHANGELOG_R17_26.md`.
- Updated `BUILD_STATUS.md` and `frontend/package.json` version.
- Existing R17.25 and earlier modules, tests, docs, install scripts and acceptance gates retained.

## Verification

- Connector + R17.25 integration: 19 passed.
- R17.24 + R17.22 + R17.23 regression: 20 passed.
- Unified execution + scope + R17.17/R17.18 coordinator regression: 42 passed.
- R17 security-boundary suite: 31 passed (8 existing FastAPI lifecycle deprecation warnings).
- Total: 112 passing test executions across four separate batches; no monolithic full-suite pass claimed.
- `python -m compileall -q backend tests`: passed.
- `bash -n install.sh`: passed.
- `python -m json.tool frontend/package.json`: passed.
- Frontend build not run because the source baseline has no `frontend/package-lock.json` and no `frontend/node_modules`.
- No live secret manager, database, cloud API, DNS provider or OCI registry was contacted. External connector tests use fakes/mocks.
- Windows-native runtime, browser E2E, clean install/upgrade/rollback and independent security review not run.

## Release decision

**GO for controlled backend/API evaluation only; NO-GO for production certification.** Live deployment-specific connector acceptance and the remaining R17.26 next actions in `BUILD_STATUS.md` are required before production consideration.
