# R17.19 DEV1 test report — 2026-12-02

## Passing batches

| Batch | Tests | Result |
|---|---:|---|
| R17.19 evidence validation + R17.18/R17.17 coordinator + R17.16 web validation | 31 | PASS |
| R17.2 unified execution | 26 | PASS |
| R17 security boundary | 31 | PASS |
| R8 infrastructure + R17.5 infrastructure + R10 identity | 42 | PASS |

Total: **130 passing test executions across separate batches**. These are not a single monolithic invocation.

## Additional checks

- `python -m compileall -q backend tests`: PASS
- `bash -n install.sh`: PASS
- `packaging/deploy_doctor.py --root . --require-frontend-build`: NOT READY; missing `frontend/package-lock.json` prevents reproducible `npm ci` and frontend build verification.

## Interrupted invocation

An initial combined invocation of the R17.2, security-boundary, R8 and R10 suites timed out after partial progress. The suites were rerun separately and each completed successfully; only the isolated completed results above are counted.

## Warnings and limitations

- Existing FastAPI `on_event` deprecation warnings remain.
- No live third-party target, cloud tenant, identity provider, database, wireless device or Bluetooth device was contacted.
- Frontend production build, browser E2E, Windows-native runtime and independent security review remain unverified.
- This is a controlled backend/API development build, not a production-certified release.
