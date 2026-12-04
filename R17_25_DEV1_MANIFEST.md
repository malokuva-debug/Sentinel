# SENTINEL AI R17.25 DEV1 manifest

- Version: `17.25.0-dev1`
- Baseline: cumulative R17.24 DEV1 source archive
- Database schema: 23 (no migration)
- New module: `backend/app/security_integrations_r1725.py`
- Modified: `backend/app/unified_execution.py`, `backend/app/autonomous_assessment_r1717.py`, `tests/test_autonomous_assessment_r1718.py`
- Tests: `tests/test_security_integrations_r1725.py`
- Docs: `docs/R17_25_PROVIDER_LAB_INTEGRATIONS.md`, `CHANGELOG_R17_25.md`, `BUILD_STATUS.md`
- Verification: 154 passing test executions across six separate batches; compileall and installer shell syntax passed
- Not run: full monolithic test suite, frontend build/browser E2E, Windows-native validation, live cloud/database/registry/application integration tests
- Release: controlled backend evaluation only; production NO-GO
