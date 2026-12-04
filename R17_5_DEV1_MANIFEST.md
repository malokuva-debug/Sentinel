# SENTINEL AI R17.5 DEV1 Manifest

- Baseline: `SENTINEL_AI_R17_4_DEV1.zip`
- Release: R17.5 DEV1 — Infrastructure and Identity Integration
- Backend API version: R17.4 API surface retained; R17.5 adapters are additive
- SQLite schema version: `20` (no migration)
- New backend module: `backend/app/infrastructure_r175.py`
- Updated backend modules: `backend/app/main.py`, `backend/app/unified_execution.py`, `backend/app/assessment_orchestration_r174.py`, `backend/app/identity_r10.py`
- New tests: `tests/test_infrastructure_r175.py` (21 focused tests)
- Assessment adapter allowlist: R8 DNS/UDP/TLS/container/Kubernetes/cloud; R10 live connector
- New documentation: `docs/R17_5_INFRASTRUCTURE_IDENTITY.md`, `docs/R17_5_TEST_REPORT.md`, `CHANGELOG_R17_5.md`
- Full backend suite: `380/380` passed across 30 test modules in five bounded batches
- Python `compileall`: passed for backend and test sources
- External live integration tests: not available; no production certification claimed
- Archive SHA-256: see adjacent `SENTINEL_AI_R17_5_DEV1.zip.sha256`
