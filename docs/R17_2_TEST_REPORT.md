# SENTINEL R17.2 DEV1 — Test Report

## New execution-engine tests

`tests/test_unified_execution_r172.py`: **21 passed** (plus the R18→R19 migration test in the R4 migration module).

Coverage includes:

- Reviewer approval gating and requester self-approval denial through the HTTP API.
- End-to-end submit → reviewer approval → queue → completion.
- Structured result linkage and omission of raw input payload from public job responses.
- WebSocket job event delivery and per-job event-chain verification.
- All persisted inventory adapters executing against the schema.
- R13 log ingestion and R16 read-only workflow execution.
- R7 safe HTTP adapter delegation to the existing pinned fetcher (mocked transport).
- R8 single-resolution pinned TCP adapter (mocked socket transport).
- Cross-scope asset rejection and current authorization revalidation.
- Idempotent duplicate submission.
- Active project quota and per-project concurrency.
- Cancellation, timeout, cooperative pause/resume, retry and reviewer approval revocation.
- Output overflow failure and arbitrary shell adapter rejection.
- Restart recovery without automatic replay and recovery of a committed reviewer approval before queueing.
- Atomic submission behavior during simulated database failure.
- Append-only job events and hash-chain verification.

## Existing regression suite

All 27 existing/new test modules were run in isolated batches because one monolithic invocation exceeded the execution time limit in this environment. Successful batches:

| Batch | Test modules | Tests |
|---|---|---:|
| A | R16 automation, R12 code security, R10 identity, R8 infrastructure, R4 job engine, R14 analyst, platform, privileged broker, probe/process runner, R13 forensics | 134 |
| B | R17.1 security boundary | 31 |
| C | R4 API/migrations (including R18→R19), R8 API, R5 recon, scanner evidence, scope, tool registry | 43 |
| D | R15 reporting | 30 |
| E | R11 validation, R6 vulnerability, R7 web, wireless and R9 wireless | 76 |
| F | R17.2 unified execution | 21 |
| **Total** | **27 modules** | **335 passed** |

The separate batches passed. A single-process full-suite run was attempted but exceeded the environment's 180–300 second command window after making progress through the modules; it is not reported as a successful monolithic run.

## Additional checks

- Python `compileall`: passed.
- Fresh schema migration and foreign-key integrity: passed.
- R18 → R19 additive migration/data preservation: covered by the new migration test.
- Frontend TS/TSX transpile syntax check: passed (17 source files, zero syntax diagnostics).
- `npm run build`: **not completed** because frontend dependencies are not installed in the source environment; Vite/React/Lucide modules are unavailable. No network dependency installation was attempted.
- Kali/Windows hardware and packaged Electron browser validation: not performed.
- Live R6 tool binaries, R7 remote target, R8 remote target, R9 radio hardware, R10 provider, R14 Ollama and R16 external worker integrations: not exercised; relevant network/model paths are mocked or inventory-only in tests.

## Known warnings

FastAPI emits deprecation warnings for existing `@app.on_event` lifecycle hooks. Existing API tests also emit SQLite ResourceWarnings for connections opened by older test fixtures. These were not introduced as execution-engine failures and remain cleanup work.

## Result

R17.2 DEV1 is a functional development checkpoint with a persisted shared registry and working API/UI surface. It is **not production-certified** and does not claim that every legacy R4/R16 execution path has been migrated.
