# R17.4 — End-to-End Assessment Orchestration

**Checkpoint:** DEV1 · **Schema:** 20 · **Classification:** partial development, not production-certified.

R17.4 adds an assessment-level state machine over the existing R5 project/asset registry, R17.2 execution registry, module stores, R11 validation, R15 evidence/reporting and R17 audit controls. It does not replace those stores or invent module results.

## Lifecycle

| Stage | What happens | Completion condition |
|---|---|---|
| 1. Project | Use an existing R5 project created from a current, independently approved authorization document. Assign project operators/reviewers and register exact in-scope assets. Create the R17.4 assessment. | A different project reviewer approves the assessment plan. Creator self-approval is rejected. |
| 2. Discovery | Submit configured R5/R7/R8/R9 adapters through the R17.2 registry. | Every configured job has its own independent approval and completed result. |
| 3. Assessment | Submit configured R6/R7/R8/R10/R12/R13/R14/R16 adapters through the same registry. | Every configured job has its own independent approval and completed result. |
| 4. Correlation | Group exact normalized fingerprints/dedup keys across R6/R7/R12/R15, record duplicate candidates, false-positive lifecycle statuses and findings missing evidence. Persist logical groups without deleting source records. | Correlation output is persisted and a stage event is recorded. |
| 5. Validation | Submit only existing R11 approved validation plans, bound to the exact project asset, authorization and R11 approval. | All configured validation jobs complete. If none are configured, an explicit reason of at least 20 characters is required; the stage is marked **skipped**, not completed. |
| 6. Evidence | Recompute SHA-256 for project R15 evidence, R11 validation evidence, and original R12 source bundles. Check storage containment and file-size boundaries. | All stored evidence hashes and paths verify. Any mismatch blocks progression. |
| 7. Reporting | Generate separate executive and technical R15 report drafts from actual project records, R12 SAST observations, execution metadata, correlation output, provenance and limitations. | Both reports pass R15 integrity checks and independent reviewer approval. |
| 8. Closure | Verify all linked jobs are terminal, no job approval is pending, both reports are approved and evidence integrity is valid. Preserve the assessment event chain and closure summary. | Assessment status becomes `closed`. |

## Project setup

1. Upload the authorization PDF through the existing Authorization workflow (`/api/authorizations/upload`). Upload leaves it pending; it does not grant permission.
2. A different reviewer approves the document using the existing reviewer process. Expired/revoked documents cannot be used.
3. In the R17.4 Assessment Orchestrator, select an existing project or create one using the approved authorization document ID and exact scope entries. R5 creates the project owner membership.
4. Register assets through R5 and assign active users as project operators/reviewers through R15 membership controls.
5. Create an assessment with a typed JSON operation plan. Assessment creator cannot approve it.

## Operation plan

The plan is immutable after creation/approval. The server validates stage-specific adapter allowlists, operation keys, project assets, exact scope, payload size and timeouts. Only adapters already registered by R17.2/R17.3 can be scheduled.

Example (local code-analysis assessment):

```json
{
  "discovery": [
    {"key": "asset-inventory", "job_type": "r5.asset_inventory", "payload": {}}
  ],
  "assessment": [
    {
      "key": "source-analysis",
      "job_type": "r12.source_analysis",
      "payload": {
        "name": "application-source",
        "files": [
          {"path": "src/app.py", "content": "# reviewed source text"}
        ]
      }
    }
  ],
  "validation": [],
  "validation_not_required_reason": "This code-only engagement has no network or exploit validation scope; no target validation is claimed."
}
```

An R11 validation operation must use an existing R11 plan and R11 approval, and must specify the exact project asset:

```json
{
  "key": "approved-r11-check",
  "job_type": "r11.approved_validation_plan",
  "asset_id": 123,
  "payload": {
    "plan_id": 42,
    "approval_id": 77,
    "operator": "operator-account",
    "confirmation": "RUN EVIDENCE_CONSISTENCY ON app.example.test"
  }
}
```

The R11 operation also needs its own R17.2 job approval. An assessment-level approval does not substitute for a job approval or the R11 operation approval.

## Stage operation and recovery

- `POST /api/r17.4/projects/{project_id}/assessments/{assessment_id}/advance` advances the current stage. For job stages, the first call submits configured jobs; later calls evaluate the latest attempt.
- Reviewers approve each job using the existing R17.2 job approval route. The requester cannot approve their own job.
- A failed job makes the stage fail visibly. `POST .../retry-stage` creates a new attempt with new job IDs and new approvals; earlier attempts remain in the history.
- Correlation and evidence stages can be re-run after correcting the underlying records/files.
- Project authorization expiry/revocation blocks further advancement. Assessment-level reviewer revocation marks the assessment blocked and revokes/cancels nonterminal linked jobs. The execution engine also checks assessment approval at adapter checkpoints.
- Report drafts are not published automatically. Each report must be approved through R15 by a reviewer other than the report author; then advance the reporting stage again.

## API

- `POST /api/r17.4/projects/{project_id}/assessments` — create assessment.
- `GET /api/r17.4/projects/{project_id}/assessments` — list assessments.
- `GET /api/r17.4/projects/{project_id}/assessments/{assessment_id}` — timeline, jobs, events, report states and source evidence references.
- `POST .../{assessment_id}/approve` — independent assessment approval.
- `POST .../{assessment_id}/reject` — reviewer rejection.
- `POST .../{assessment_id}/revoke` — reviewer revocation and job termination.
- `POST .../{assessment_id}/advance` — progress current stage.
- `POST .../{assessment_id}/retry-stage` — create a new job attempt after a failed job stage.
- `GET .../{assessment_id}/events/verify` — verify the append-only stage-event hash chain.
- `GET .../{assessment_id}/source-evidence/{evidence_id}` — project-authorized download of original R12 source evidence after path and hash validation.

All routes require the R17.1 session boundary and explicit project membership/role checks. The job engine retains its own authorization, exact target scope, independent job approval, timeout and execution controls.

## Evidence and reporting

- R12 original source bundles are written beneath `DATA_DIR/r174-source-evidence/<project_id>/` with directory mode `0700`, file mode `0600`, generated filenames, bounded sizes and SHA-256. The source is never executed.
- R12 source evidence is **not encrypted at rest** in DEV1. Use encrypted storage/volume controls in deployment; the report states this limitation.
- Evidence stage verifies project R15 evidence, R11 validation evidence and R12 original source bundles. It does not silently accept missing files, hash mismatch or path escape.
- Technical report normalizes R12 static-analysis observations as unconfirmed with rule/path/line, source-analysis ID, execution ID, source-evidence ID and input hash. Existing R6/R7/R10/R15 findings retain their lifecycle status, confidence and evidence references.
- Executive report carries summarized risk/counts and limitations. Technical report carries full finding details, confirmed/unconfirmed separation, evidence references, asset relationships, execution records and correlation output.
- Both reports remain drafts until independent R15 approval. Closure refuses to proceed while either report is unapproved or altered.

## Adapter coverage and limitations

The orchestrator schedules only actual registered R17.2 adapters. Current adapter coverage includes R5 inventory snapshots; R6 finding inventory/local dependency scanning; R7 web inventory and safe HTTP methods; R8 service inventory/TCP connect checks; R9 authorized wireless inventory; R10 identity inventory/import; R11 exact-plan validation; R12 local static source analysis; R13 forensic inventory/log ingestion; R14 knowledge/local AI analysis; and R16 read-only workflow adapters.

This is not a claim that every stage has a live scanner. R5 asset inventory is a snapshot, not active network discovery. R7 is safe HTTP, not exploit testing. R10 connectors, R14 Ollama and R16 non-read-only workflow paths require their own integration tests. Tool availability is environment-specific. Unconfigured operations are not silently reported as successful.

## Audit and integrity

Assessment stage events are written under `BEGIN IMMEDIATE`, linked by sequence and SHA-256 chain, and protected by SQLite UPDATE/DELETE rejection triggers. Backup restore validates schema 20, required R17.4 tables/triggers, existing R17.2 job event chains, the global audit chain and every assessment event chain. This is tamper-evident against ordinary application writes, not immutable against a host/database administrator who can replace the SQLite file or drop triggers.

## Known gaps

- DEV1 controlled end-to-end test is an in-process local code-analysis assessment using actual R12 static analysis and R11 evidence-only validation. It is not a live network assessment of a separate disposable VM or container.
- Discovery adapters are configured by the operator; no automatic broad network discovery, DNS brute force, certificate enumeration or host expansion is invented by the orchestrator.
- The UI polls the timeline every three seconds; it does not yet stream assessment-stage events over a dedicated WebSocket. Existing R17.2 job WebSockets remain available.
- Original source evidence has restrictive filesystem permissions but no at-rest encryption or external WORM storage.
- Full browser E2E, React/Vite production build, Kali 2026.3, ARM64, Windows, and packaged Electron validation remain outstanding.
- The existing SQLite backup is a database backup; external evidence files need a separate protected file-store backup procedure.
