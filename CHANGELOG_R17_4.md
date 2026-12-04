# Changelog — R17.4 DEV1

## Added
- Assessment lifecycle orchestration over existing R5/R6/R7/R8/R9/R10/R11/R12/R13/R14/R16 adapters and the R17.2 execution engine.
- Project-linked assessment records, independent reviewer approval/rejection/revocation, stage event chain and per-stage job links/attempts.
- Stage-gated orchestration from discovery through assessment, correlation, validation, evidence, dual-report review and closure.
- Logical duplicate correlation groups, false-positive status collection, missing-evidence identification and provenance.
- Protected original R12 source evidence storage and SHA-256 verification; project-authorized evidence retrieval.
- Executive and technical report drafts with confirmed/unconfirmed separation, execution metadata, asset relationships, evidence references and limitations.
- Assessment Orchestrator navigation workspace with project creation from an approved authorization document, asset registration, member assignment, approvals, job state and timeline.
- Schema 20 and backup-restore validation for R17.4 tables and event-chain integrity.

## Security
- Assessment approval and project authorization are revalidated before stage progression and at execution checkpoints.
- Assessment revocation terminates nonterminal linked jobs; jobs cannot continue under revoked assessment approval.
- Each execution job still requires its own reviewer approval; R11 validation also requires its independent exact-plan approval.
- Scope changes and expired/revoked authorization block operations.
- Evidence file paths are checked against project-specific roots and size limits before hashing/download.
- Assessment stage events reject ordinary UPDATE/DELETE and are verified during backup restore.

## Validation
- 359/359 backend tests passed across 29 modules in bounded batches.
- 18 frontend files syntax-transpiled with zero syntax diagnostics.
- Full `npm run build` remains blocked because frontend dependencies are absent.
- Controlled test covers local R12 static analysis + R11 evidence-only validation, not live network discovery or exploitation.

## Limitations
- No live network lab, disposable VM/container, browser E2E, Kali/ARM64/Windows or packaged Electron validation in this checkpoint.
- R12 original source bundles use filesystem permissions but are not encrypted at rest.
- SQLite backup does not include external evidence files; file-store backup must be configured separately.
