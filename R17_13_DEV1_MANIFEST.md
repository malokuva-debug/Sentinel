# SENTINEL AI R17.13 DEV1 Manifest

- Version: `17.13.0-dev1`
- Baseline: `SENTINEL_AI_R17_12_DEV1.zip`
- Baseline SHA-256: `14854c12a5d52cc098af0710619e8385a04a008856c73dfbf01e68c29957d88a`
- Database schema: 22 (unchanged)
- Release class: development increment; NO-GO / not certified

## Added
- `backend/app/ai_workflows_r1713.py`
- `tests/test_ai_workflows_r1713.py`
- `docs/R17_13_AI_SECURITY_WORKFLOWS.md`
- `CHANGELOG_R17_13.md`
- `R17_13_DEV1_MANIFEST.md`

## Modified
- `backend/app/main.py` — three authenticated project-scoped workflow APIs
- `backend/app/ai_offensive_catalog_r1712.py` — R17.13 capability status
- `BUILD_STATUS.md`

## APIs
- `POST /api/r17.13/projects/{project_id}/ai/attack-paths`
- `POST /api/r17.13/projects/{project_id}/ai/findings/validate`
- `POST /api/r17.13/projects/{project_id}/ai/model-redteam`

## Verification
See `docs/R17_13_AI_SECURITY_WORKFLOWS.md` and `BUILD_STATUS.md` for exact tests and limitations.
