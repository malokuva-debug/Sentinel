# R17.8 DEV1 Test Report

## Backend regression

**411 tests passed, 0 failed, across 33 test modules in five bounded batches.**

| Batch | Test modules | Result |
|---|---|---:|
| 1 | assessment orchestration, R16 automation/API, R12 code security, R10 identity, R17.5 infrastructure, R8 infrastructure | 83 passed |
| 2 | job engine, R14 local AI, operational tool registry, platform, privileged broker, probe, process runner | 65 passed |
| 3 | R13 forensics, R17.6 wireless/reverse, R17.7 analyst, R17.8 worker agent, R17 security boundary, R4 API/migrations | 106 passed |
| 4 | R8 API, R5 recon, R15 reporting, scanner evidence, scope, tool registry, R17.2 unified execution | 81 passed |
| 5 | R11 validation, R6 vulnerability, R7 web, wireless, R9 wireless | 76 passed |

The R17.8 coverage includes all eight workflow handlers; independent approval; retries and restart recovery; schedule locking; dead-letter replay; duplicate prevention; plugin signature rejection, recursive schemas and sandbox fail-closed/crash behavior; worker mTLS identity binding, project assignment, lease/heartbeat/completion, revoked authorization, duplicate claims and worker recovery; CI signature/replay handling; outbound webhook signing, delivery retry and atomic outbox locking.

## Static/build checks

- `python -m compileall -q backend tests tools`: PASS.
- Fresh SQLite initialization: schema 22, integrity check OK, R17.8 tables and columns present.
- OpenAPI: R16 workflow run, R17.2 job submission, R17.8 worker claim, plugin registration, CI and outbound webhook routes present.
- Worker and gateway CLI `--help`: PASS.
- TypeScript/TSX syntax transpilation: 18 files, 0 syntax diagnostics.

## Known verification gaps

- `npm run build` fails at `tsc -b` because `react`, `react-dom`, `lucide-react` and their type declarations are not installed. No network dependency installation was attempted. Vite production bundle and semantic type-check remain unverified.
- `bwrap` is not installed in this environment. Plugin sandbox fail-closed and simulated crash paths were tested; a real isolated plugin process was not.
- No real TLS/mTLS gateway handshake or remote worker host was available. Certificate fingerprint binding, proxy HMAC, authorization and lease behavior were tested through the API harness.
- Outbound HTTPS delivery was mocked; no live external webhook receiver or GitHub/GitLab service was contacted.
- No production load test, cross-platform test, or independent security audit was performed.

**Classification:** backend-tested development checkpoint, not production-certified.
