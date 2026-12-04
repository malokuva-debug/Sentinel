# SENTINEL AI R17.24 DEV1 manifest

- Version: `17.24.0-dev1`
- Baseline: cumulative R17.23 DEV1 source archive
- Database schema: 23 (no migration)
- New module: `backend/app/security_integrations_r1724.py`
- Modified: `backend/app/main.py`, `backend/app/unified_execution.py`, `backend/app/autonomous_assessment_r1717.py`
- Tests: `tests/test_security_integrations_r1724.py`; R10 API guard test; coordinator report-draft persistence assertion
- Docs: `docs/R17_24_CONTROLLED_INTEGRATIONS.md`, `CHANGELOG_R17_24.md`, `BUILD_STATUS.md`
- Release: controlled backend evaluation only; production NO-GO
