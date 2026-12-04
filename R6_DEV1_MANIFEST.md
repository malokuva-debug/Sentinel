# SENTINEL AI R6 DEV1 Manifest

- Base: SENTINEL AI R5 DEV1 archive (R3/R4/R5 retained)
- Backend API version: 6.0.0-dev
- Frontend package version: 6.0.0-dev1
- Database migration: 6 (additive; migration checksums retained)
- R6 modules: `backend/app/vulnerability_engine.py`, `backend/app/vulnerability_adapters.py`
- UI: `frontend/src/VulnerabilityWorkspace.tsx` integrated into main navigation
- Tests: `tests/test_vulnerability_r6.py`, R6 API integration test in `tests/test_r4_api.py` (82/82 suite pass)
- Fixtures: `tests/fixtures/r6/`
- Documentation: `docs/R6_VULNERABILITY_INTELLIGENCE.md`

This is a Development 1 checkpoint. Greenbone/OpenVAS runtime, live scanner execution,
all vendor output parsers, complete intelligence bulk synchronization, production
frontend build and Kali hardware validation remain unverified or incomplete. Do not
represent this artifact as a production-certified release.
