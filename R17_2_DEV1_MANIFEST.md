# SENTINEL AI R17.2 DEV1 — Source Manifest

- Version: `17.2.0-dev1`
- Baseline: R17.1 DEV2
- Database schema: 19
- Release class: partial development checkpoint; not production-certified
- Source archive: `SENTINEL_AI_R17_2_DEV1.zip`

## Added source

- `backend/app/unified_execution.py` — shared job registry, worker coordinator, approval and authorization revalidation, lifecycle controls, result/event storage and R5–R16 adapters.
- `backend/app/db.py` — additive migration 19, atomic job/approval/first-event creation, append-only per-job event chain helpers.
- `backend/app/main.py` — authenticated project-scoped job APIs, approval/revocation controls, WebSocket stream and event verification.
- `frontend/src/ExecutionCenterR17_2.tsx` — execution center UI.
- `frontend/src/App.tsx`, `frontend/src/style.css` — navigation and styling.
- `tests/test_unified_execution_r172.py` — lifecycle, module adapter, HTTP and WebSocket tests.
- `tests/test_r4_migrations.py` — R18→R19 migration preservation test.

## Documentation

- `docs/R17_2_EXECUTION_ENGINE.md`
- `docs/R17_2_TEST_REPORT.md`
- Updated `BUILD_STATUS.md`, `README.md`, `CHANGELOG-R17.md`, `RELEASE_MANIFEST.md` and endpoint policy matrix.

## Verification

- 21 R17.2 engine/API tests passed.
- 1 R18→R19 migration test passed (22 focused checks total).
- 335 cumulative backend tests passed across isolated batches (27 modules).
- Python compilation passed.
- 17 TS/TSX files passed syntax transpilation.
- Full frontend build not verified: React/Vite/Lucide dependencies absent.

## Deliberate limitations

- R4 privileged broker queue remains separate.
- Legacy R16 schedules, triggers, external workers and old workflow-run path are not fully migrated.
- R5 inventory adapter does not initiate live discovery.
- R6 new engine exposes only separately approved local OSV/Trivy scans, not network scanner adapters.
- R7 active testing, R9 RF transmission, R10 live provider connectors and R14 live Ollama inference are not validated.
- Local single-process SQLite only; no distributed workers.
- No universal OS resource sandbox for all Python adapters.
- Kali 2026.3, Windows, ARM64, physical hardware and packaged Electron E2E are untested.
