# SENTINEL R17.7 DEV1 — Test Report

## Verification summary

- Backend regression: **387/387 passed** across 31 test modules in six bounded batches.
- Batch counts: 76 + 72 + 69 + 29 + 65 + 76 = 387.
- New R17.7 analyst tests: **17/17 passed**.
- Existing R14 tests: 26 passed in the focused R14/R17.7 run.
- R17.6 wireless/reverse-engineering tests remain in the regression suite.
- `python -m compileall -q backend tests`: PASS.
- TypeScript TSX syntax transpilation for `AIAnalystWorkspaceR14.tsx`: 0 diagnostics.
- R17.6 schema 20 to R17.7 schema 21 additive migration with selected model preservation: PASS.
- OpenAPI route presence and database integrity/schema checks: PASS.
- Archive integrity and SHA-256 are recorded in the release manifest/sidecar.

## New R17.7 coverage

- Prompt-injection pattern detection and instruction-line quarantine.
- Sentence-level unsupported factual claim marking.
- Invalid/fabricated citation removal.
- Secret redaction.
- Unsafe recommendation blocking.
- Contradiction candidate generation.
- Finding correlation and false-positive review indicators.
- PDF and DOCX extraction; source code and structured JSON ingestion.
- Project-scoped PDF upload API and secret redaction.
- Local embedding hybrid ranking using deterministic test vectors; lexical fallback.
- RAM/VRAM resource estimate advisory.
- Seven-case deterministic policy evaluation and persisted API result.
- Additive R20-to-R21 migration preservation.
- Unified `r14.local_ai_analysis` adapter remains analysis-only and routes through `r14_chat`.

## Execution batches

| Batch | Test modules | Passed |
|---|---|---:|
| 1 | assessment orchestration, automation, code security, identity, infrastructure, job engine | 76 |
| 2 | R14 analyst, R17.7 analyst, operational tool registry, platform, privileged broker, probe | 72 |
| 3 | process runner, R13 forensics, R17.6 wireless/reverse, R17 security boundary | 69 |
| 4 | R4 API/migrations, R8 API, R5 recon | 29 |
| 5 | R15 reporting, scanner evidence, scope, tool registry, unified execution | 65 |
| 6 | R11 validation, R6 vulnerability, R7 web, R9 wireless | 76 |

The full suite was executed in bounded batches rather than claiming a single monolithic run.

## Not verified

- No live Ollama service, installed model or embedding model was available. Actual local inference, offline inference, model pull, crash recovery against Ollama and real embedding API behavior remain unverified.
- No live GPU memory-fit validation.
- No scanned PDF OCR.
- No dependency-installed Vite build/browser E2E (`frontend/node_modules` absent).
- No Windows/macOS/ARM64 or production certification.

**Result:** R17.7 backend regression passed; live model/runtime and frontend build are explicitly unverified.
