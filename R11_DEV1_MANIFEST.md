# R11 DEV1 Manifest

- Version: 11.0.0-dev1
- Database schema: 11
- Base: SENTINEL AI R10 DEV1
- New backend: `backend/app/validation_r11.py`
- New frontend: `frontend/src/ValidationWorkspaceR11.tsx`
- New migration: schema 11 tables for plans, approvals, labs, runs, evidence and lab artifacts
- New tests: `tests/test_validation_r11.py`
- Fixture: `tests/fixtures/r11/intentionally_vulnerable_web_evidence.json`
- Documentation: `docs/R11_CONTROLLED_VALIDATION.md`
- Safety: no arbitrary shell; no remote exploit execution; no automatic finding-to-exploit; no credential access/persistence/lateral movement/exfiltration
- Metasploit/external Atomic: structured catalog only, execution disabled
- Lab: SENTINEL-managed file sandbox, not a VM/container
