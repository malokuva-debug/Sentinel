# R14 DEV1 Manifest

- Product: SENTINEL AI
- Release: R14 DEV1
- API: 14.0.0-dev1
- Database schema: 14
- Base: complete R13 DEV1 source archive
- New backend: `backend/app/analyst_r14.py`
- New frontend: `frontend/src/AIAnalystWorkspaceR14.tsx`
- Main integration: `backend/app/main.py`, `backend/app/db.py`, `frontend/src/App.tsx`
- Tests: `tests/test_local_ai_r14.py`
- Docs: `docs/R14_LOCAL_AI_SECURITY_ANALYST.md`
- Policy: loopback Ollama only; active project authorization required; AI cannot approve or execute; plans remain proposals.
- Verification: see `R14_TEST_RESULTS.txt`.
