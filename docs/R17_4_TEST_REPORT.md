# R17.4 DEV1 — Test and Verification Report

## Environment

- Linux x86_64 development container, Python 3.13, SQLite.
- This is not a Kali 2026.3, Windows, ARM64 or packaged Electron validation environment.

## R17.4 focused tests

**10/10 passed** in `tests/test_assessment_orchestration_r174.py`:

1. Full project-to-closure path using a controlled local source-analysis fixture, real R12 static analysis, a separately approved R11 evidence-consistency validation operation, evidence verification, executive + technical report drafts and reviewer approvals.
2. Explicit validation skip is labelled `skipped`, never `completed`.
3. Independent assessment self-approval is rejected.
4. Assessment reviewer revocation blocks the assessment and terminates an active linked job.
5. Expired authorization blocks stage advancement.
6. Out-of-scope asset relationship change blocks job submission.
7. Unsupported/missing adapter is rejected at plan validation.
8. Duplicate finding fingerprints are grouped without deleting source records.
9. Evidence hash mismatch blocks evidence stage.
10. Failed job state and new approval-gated retry attempt are persisted; OpenAPI route inventory is verified.

## Full backend suite

**359/359 tests passed across all 29 test modules**, run in bounded batches to fit the command execution window. Counts by batch:

- 123 tests: orchestration, R16, R12, R10, R8, R14, tool registry and platform modules.
- 77 tests: privileged broker, process runner, R13, R17.1 security boundary, R8 API and R5 recon.
- 111 tests: shared evidence, scope, tool registry, R17.2 execution, R11 validation, R6, R7 and R9 wireless.
- 10 tests: R4 API.
- 8 tests: R3–R17 migration/backup tests.
- 30 tests: R15 reporting.

Some migration subsets were re-run independently after schema 20 was added; the total above counts each test method once.

## Additional checks

- Python `compileall`: passed.
- Fresh schema 20 initialization and migration: passed in the orchestration tests.
- Schema upgrade/data preservation: passed; migration expectation tests now target version 20.
- R17.4 OpenAPI paths: present, including create/list/timeline/approve/reject/revoke/advance/retry/event verification/source evidence download. Full API inventory: 249 unique paths / 277 HTTP operations.
- Assessment stage-event hash chain verification: passed; append-only trigger blocks ordinary delete.
- Database backup/restore validation: updated to require schema 20, R17.4 tables/triggers and stage-event hash-chain verification; existing backup/restore regression passed.
- Frontend TypeScript/TSX syntax transpilation: 18 files, zero syntax diagnostics.
- `npm run build`: blocked at TypeScript compilation because React, React DOM and Lucide dependencies/types are not installed. No dependency install or network access was attempted.

## Controlled assessment scope

The successful full-path test uses a test database fixture, a project with exact scope, real R5 inventory snapshot, real R12 static source analysis of a harmless source snippet, and real R11 evidence-consistency validation. It creates original source evidence, verifies hashes, generates both reports, approves them with a different reviewer and closes the assessment.

It is a controlled local code/evidence assessment—not a live network discovery scan, not an exploit test, and not an independent disposable VM/container penetration test. The source fixture is not a production customer authorization document.

## Release decision

R17.4 DEV1 is a verified orchestration development checkpoint, not production-ready. Browser E2E, full frontend build, network-lab discovery, file-store backup/encryption, live integrations and cross-platform packaging remain unverified.
