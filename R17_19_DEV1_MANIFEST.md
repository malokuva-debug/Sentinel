# SENTINEL AI R17.19 DEV1 manifest

- Version: `17.19.0-dev1`
- Baseline: cumulative R17.18 DEV1 source, continued in place
- Database schema: 23; no migration
- Autonomous assessment profile: `r17.autonomous_infrastructure_assessment:v3`
- New module: `backend/app/vulnerability_validation_r1719.py`
- New adapter: `r17.19.evidence_validation` in `backend/app/unified_execution.py`
- Coordinator: invokes exact-asset evidence validation as the final step of every per-asset assessment
- Evidence sources: R7 web findings, R10 identity findings, R8 observations/services, R6 findings and current R17.16 read-only web/API baseline
- API: `/api/r17.19/catalog`, `/preview`, `/run`, `/report`; older R17.17/R17.18 routes remain compatible
- Evidence states: `signal_reproduced`, `not_reproduced_in_this_run`, `specialist_validation_required`
- Evidence integrity: SHA-256 per candidate assessment record
- Safety: no finding lifecycle mutation; no automatic `Confirmed` status; no exploit payloads, credential attempts, infrastructure mutation, persistence, stealth or data extraction
- Verification: 31 R17.19/coordinator/web tests passed; 26 R17.2 tests passed; 31 security-boundary tests passed; 42 R8/R10 infrastructure and identity tests passed (separate batches)
- Additional checks: Python compileall passed; `bash -n install.sh` passed
- Release: controlled backend/API evaluation only; production NO-GO because `frontend/package-lock.json` is absent and frontend build/E2E is unverified
