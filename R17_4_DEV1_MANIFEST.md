# SENTINEL AI R17.4 DEV1 Manifest

- Baseline: `SENTINEL_AI_R17_3_DEV1.zip`
- Release: R17.4 DEV1 — End-to-End Assessment Orchestration
- Backend API version: `17.4.0-dev1`
- Frontend package version: `17.4.0-dev1`
- SQLite schema version: `20`
- New backend module: `backend/app/assessment_orchestration_r174.py`
- New migration: `r17_4_assessment_orchestration`
- New UI: `frontend/src/AssessmentOrchestratorR17_4.tsx`
- New tests: `tests/test_assessment_orchestration_r174.py`
- Documentation: `docs/R17_4_ASSESSMENT_ORCHESTRATION.md`, `docs/R17_4_TEST_REPORT.md`
- Full backend suite: 359/359 tests passed across 29 test modules in bounded batches.
- Frontend syntax: 18 files, zero syntax diagnostics.
- Full Vite build: blocked by missing React/React DOM/Lucide dependencies.
- Release status: partial development checkpoint; not production-certified.

## New database objects

- `r174_assessments`
- `r174_job_links`
- `r174_correlation_groups`
- `r174_stage_events` (append-only hash chain)
- `r174_source_evidence`

## Main API surface

- `POST /api/r17.4/projects/{project_id}/assessments`
- `GET /api/r17.4/projects/{project_id}/assessments`
- `GET /api/r17.4/projects/{project_id}/assessments/{assessment_id}`
- `POST .../{assessment_id}/approve`
- `POST .../{assessment_id}/reject`
- `POST .../{assessment_id}/revoke`
- `POST .../{assessment_id}/advance`
- `POST .../{assessment_id}/retry-stage`
- `GET .../{assessment_id}/events/verify`
- `GET .../{assessment_id}/source-evidence/{evidence_id}`

## SHA-256

Generated for the final source archive after all files and tests are frozen. See adjacent `SENTINEL_AI_R17_4_DEV1.zip.sha256`.
