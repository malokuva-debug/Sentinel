# R17.25 DEV1 Test Report

Date: 2026-12-03

| Batch | Result |
|---|---:|
| R17.25 + R17.24 integration tests | 18 passed |
| Autonomous assessment coordinator/profile | 10 passed, 8 existing deprecation warnings |
| Unified execution + scope | 32 passed, 8 existing deprecation warnings |
| Security boundary suite | 31 passed, 8 existing deprecation warnings |
| R17.21–R17.23 provenance/cloud/offensive regression | 20 passed |
| R15 reporting + R17.19 evidence + R17.20 posture | 44 passed, 8 existing deprecation warnings |
| **Total executions across separate batches** | **155 passed** |

- `python -m compileall -q backend tests`: PASS.
- `bash -n install.sh`: PASS.
- This is not a monolithic full-suite result; component batches were run separately. A combined multi-suite invocation timed out during the security-boundary batch; the batch was rerun separately and passed.
- Frontend build was not run because `frontend/package-lock.json` and `frontend/node_modules` are absent.
- No live AWS/Azure/GCP, PostgreSQL/MySQL, OCI registry or external application was contacted.
- Existing FastAPI `on_event` lifecycle deprecation warnings remain.
