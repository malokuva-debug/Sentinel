# SENTINEL AI R17.18 DEV1 manifest

- Version: 17.18.0-dev1
- Baseline: cumulative R17.17 DEV1 source
- Schema: 23; no migration
- Profile: `r17.autonomous_infrastructure_assessment:v2`
- New source module: exact-asset database and identity evidence snapshots in `backend/app/unified_execution.py`
- Planner: expanded asset map in `backend/app/autonomous_assessment_r1717.py`
- API: `/api/r17.18/catalog`, `/preview`, `/run`, `/report`; `/api/r17.17/*` remains compatible
- Tests: `tests/test_autonomous_assessment_r1718.py` plus R17.17, R17.16, R17.2, R10 and R8 regression suites
- Verification: 98 targeted tests passed; backend compile and `bash -n install.sh` passed
- Release: controlled backend/API evaluation only; production release blocked by missing pinned `frontend/package-lock.json` and unverified frontend build/E2E
- Safety: read-only evidence correlation and local posture only; no database login, live directory connector bypass, credential attempts, exploit payloads, persistence, stealth, destructive changes or data extraction
