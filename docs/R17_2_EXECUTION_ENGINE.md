# SENTINEL R17.2 — Unified Execution Engine (DEV1)

**Checkpoint:** R17.2 DEV1  
**Database schema:** 19  
**Baseline:** R17.1 DEV2  
**Status:** Development checkpoint; not a production certification.

## 1. Architecture

`backend/app/unified_execution.py` is the shared persisted job registry and lifecycle coordinator. Module adapters register explicit Python handlers in `ADAPTERS`; clients cannot submit arbitrary function names, shell strings, executable paths, or dynamic plugin code.

The engine uses:

- SQLite migration 19 (`r17_jobs`, `r17_job_approvals`, `r17_job_events`).
- Atomic job + approval + first-event creation using `BEGIN IMMEDIATE`.
- UUID job identifiers and project/owner-scoped idempotency keys.
- A bounded local worker pool (4 workers by default).
- Per-project concurrency of 2 and an active-job quota of 20.
- A queue capacity of 256; queue overflow fails closed.
- A timeout range of 1–3600 seconds (default 900).
- Payload cap 2 MiB, structured result cap 4 MiB and cumulative output cap 1 MiB.
- Persisted progress and ordered event history.

R17.2 is a local single-process worker coordinator. Its in-memory semaphores are not a distributed lock or multi-host scheduler. Do not run multiple API worker processes against the same SQLite database and assume global concurrency is coordinated.

## 2. Lifecycle

Supported persisted states:

`authorization_pending → approved → queued → running → completed`

Failure/control states:

- `paused` / `running` for cooperative adapters only.
- `cancelling` → `cancelled`.
- `failed` for adapter errors, worker interruptions and unrecoverable failures.
- `timed_out` for deadline expiry.
- `permission_denied` for authorization, scope or approval failure.

`approved` is recorded as a distinct event and state, then the job is moved to `queued`. The independent approval record remains authoritative and is checked immediately before execution and at adapter checkpoints.

Retry creates a new UUID job and a new pending approval; it does not replay the old execution record. On application restart, `running`, `paused` and `cancelling` jobs are marked failed with `worker_interrupted`. They are never automatically replayed because the original operation may have partially completed. A reviewer decision committed immediately before a crash is recovered into the queue only if its approval is still approved and unexpired; otherwise the job is denied.

## 3. Authorization and approval

Before execution and at checkpoints, the engine verifies:

1. Project still exists and is active/planned.
2. Job owner account remains active.
3. Job owner still has project membership (administrator-owned jobs are the explicit exception).
4. The job's authorization document is still the current project document, approved and unexpired.
5. Reviewer approval exists, is approved and has not expired/revoked.
6. Optional asset is linked to the same project as `in_scope`, remains authorized and still matches the exact approved project scope.
7. Optional finding/evidence references belong to the same project.

Every job requires an independent reviewer/admin decision. The requester cannot approve their own job, including when the requester is an administrator. Approval expires after 24 hours. Revocation immediately cancels active work and sets `permission_denied`; terminal jobs cannot be retroactively changed by revoking their approval.

The R11 adapter additionally requires the existing R11 plan-specific approval, exact target, exact test ID, independent operator confirmation and parameter equality. The R10 import adapter additionally requires its existing exact provider/asset/operation permission. The R6 local scanner adapter additionally requires the existing separate local-scan approval.

## 4. Registered module adapters

| Module | Adapter | Actual behavior and boundaries |
|---|---|---|
| R5 | `r5.asset_inventory` | Reads current project asset inventory. It does not initiate network discovery. |
| R6 | `r6.finding_inventory` | Reads existing vulnerability findings; no scanner is claimed. |
| R6 | `r6.local_dependency_scan` | Runs only OSV Scanner or Trivy against the exact reviewer-approved local path contained within `data/assessment-workspace`, using the fixed argument-array builder and bounded process runner. |
| R7 | `r7.web_inventory` | Reads persisted web sites/routes/findings; sends no requests. |
| R7 | `r7.safe_http_request` | One exact authorized asset, GET/HEAD/OPTIONS only, using the existing DNS-pinned HTTP fetcher. No active payload testing. |
| R8 | `r8.service_inventory` | Reads persisted infrastructure observations; sends no probes. |
| R8 | `r8.tcp_assessment` | TCP connect-only checks on the R8 port allowlist. Resolves and validates once, pins the returned IPv4/IPv6 set for all selected ports, sends no application payload and stores observations. |
| R9 | `r9.wireless_inventory` | Reads persisted authorized wireless inventory and permission records; no RF transmission. |
| R9 | `r9.local_hardware_inventory` | Local read-only wireless hardware inventory. It does not pair, impersonate, deauthenticate or transmit. |
| R9 | `r9.cached_wifi_inventory` | Reads cached Wi-Fi observations without a new scan. |
| R10 | `r10.identity_inventory` | Reads persisted identity inventory. |
| R10 | `r10.inventory_import` | Imports supplied read-only inventory through the existing R10 normalizer after exact provider/asset permission and operator confirmation. It does not call a cloud provider. |
| R11 | `r11.validation_inventory` | Reads plans and runs; no validation action. |
| R11 | `r11.approved_validation_plan` | Runs only the existing explicitly approved R11 test plan through its existing exact-target and operator-confirmation checks. |
| R12 | `r12.source_analysis` | Performs actual static source analysis on bounded supplied files and persists the analysis. It does not execute uploaded source or binaries. |
| R13 | `r13.forensic_inventory` | Reads persisted forensic cases/events. |
| R13 | `r13.log_ingestion` | Parses and redacts supplied log text through the existing R13 ingestion path and persists normalized events. |
| R14 | `r14.knowledge_inventory` | Reads persisted project knowledge metadata; no model inference. |
| R14 | `r14.local_ai_analysis` | Invokes the existing local Ollama analyst with its redaction and evidence-context controls. Requires a configured/available model; no live inference was performed in this build environment. |
| R16 | `r16.workflow_inventory` | Reads workflow definitions and run state; no nodes executed. |
| R16 | `r16.readonly_workflow` | Executes only existing read-only inventory/vulnerability/evidence-summary node types. Validation, approval and reporting nodes are refused and must use their own approval flows. |

## 5. Execution security

- No generic shell executor exists in R17.2.
- R6 uses registered adapter IDs, fixed argument arrays, no shell, bounded timeout/output and the existing process-group termination runner.
- R7 uses the existing pinned HTTP transport and safe methods.
- R8 resolves once, rejects prohibited address classes through the R8 address validator and connects only to the validated pinned addresses.
- R9 uses bounded read-only hardware discovery; no pairing or RF transmission is introduced.
- R10/R11 preserve their module-specific independent approvals.
- Uploaded source is analyzed as data; it is not executed.
- Result and output size limits are enforced by the engine.
- The new engine does not run as root and does not provide a generic privileged-operation path.

OS-enforced CPU/memory/process limits are available only for adapters that use the existing bounded process runner. They are not a universal cgroup/job-object sandbox for every Python adapter. The R9 local hardware helper uses fixed read-only commands with timeouts, but is not placed in a separate OS resource container.

## 6. Results and evidence

Every completed job stores a `sentinel.execution-result.v1` envelope with:

- project ID
- asset ID (nullable for project-level jobs)
- finding ID (nullable)
- evidence ID (nullable)
- execution/job ID
- authorization document ID
- module, job type and structured adapter data

Finding and evidence links are validated against the same project at submission and again before completion. R6/R11/R13 adapters also persist their native module records/evidence through the existing module functions.

## 7. Events and live interface

Every state/progress/output event is persisted in `r17_job_events`. Each event stores its sequence, previous hash and SHA-256 digest. SQLite triggers reject UPDATE/DELETE of event rows. The event verification endpoint recomputes the per-job chain.

WebSocket route:

`/api/r17.2/projects/{project_id}/jobs/{job_id}/stream`

The route requires a current R15 session and an allowed local Origin. It checks project/job binding and revalidates the session and project policy every 500 ms. It closes on terminal state, session revocation or access loss. Project members may read job events; only the owner/admin can cancel or control a job; reviewer/admin may approve/revoke. Output events are bounded and supported, but the current process runner returns captured stdout when the adapter finishes; incremental live stdout chunking is not yet implemented.

Frontend: `Execution Center` in the main navigation submits jobs, displays lifecycle/progress/results/errors and consumes the WebSocket event stream.

## 8. API

- `GET /api/r17.2/catalog`
- `POST /api/r17.2/projects/{project_id}/jobs`
- `GET /api/r17.2/projects/{project_id}/jobs`
- `GET /api/r17.2/projects/{project_id}/jobs/{job_id}`
- `POST .../{job_id}/approve`
- `POST .../{job_id}/approval/revoke`
- `POST .../{job_id}/cancel`
- `POST .../{job_id}/pause`
- `POST .../{job_id}/resume`
- `POST .../{job_id}/retry`
- `GET .../{job_id}/events`
- `GET .../{job_id}/events/verify`
- `WS .../{job_id}/stream`

Submission JSON accepts `job_type`, `payload`, optional `asset_id`, `assessment_id`, `finding_id`, `evidence_id`, and `timeout_seconds`. An `Idempotency-Key` header can be supplied. The public job representation intentionally omits the stored input payload to prevent source or secret leakage.

## 9. Explicit migration gaps

R17.2 DEV1 is not a claim that all old execution paths have been redirected:

- The R4 privileged package/broker queue remains a separate, constrained subsystem. It has not been moved into the general job engine because it has its own privilege boundary, artifact and cleanup semantics.
- Existing R16 schedules, inbound event triggers, external worker leases and old workflow-run endpoints are not all redirected through R17.2. The new unified R16 adapter supports only safe read-only workflow node types.
- Existing R5 discovery endpoints do not become live network discovery merely because the inventory adapter exists.
- Existing R6 network scanners are not exposed through the new engine; only local approved OSV/Trivy scans are registered here.
- R7 active testing, R9 RF transmit operations, R10 live cloud connectors and R14 model downloads are not enabled by these adapters.
- This is a single-process SQLite engine, not a distributed worker fabric.
- Browser testing against a packaged Electron origin, multi-process contention, Windows process limits and production Ollama execution remain outstanding.

Do not mark R17.2 complete until the legacy paths above are either migrated with equivalent safety or formally retained as isolated subsystems, and the remaining deployment/browser tests pass.
