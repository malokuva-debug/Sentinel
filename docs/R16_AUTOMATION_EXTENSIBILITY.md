# SENTINEL R16 — Automation and Extensibility (DEV1)

## Security model

R16 workflows are project-scoped and use the R15 bearer session and role model. Every workflow start checks current project authorization; the runner repeats the check before every node and retry. Authorization revocation, expiry, project pause/completion, or missing membership rejects or stops execution. Schedules do not cache authorization decisions.

The R16 DEV1 workflow handlers are intentionally read-only summaries of existing project data. Discovery and inventory nodes summarize already-linked assets; vulnerability assessment summarizes existing R6 findings; evidence collection lists R15 evidence metadata. Validation, approval and reporting nodes pause at a human checkpoint. No node starts a network scan, exploits a vulnerability, changes a target, publishes a report, executes a command, or invokes Ollama automatically.

## Workflow definition

A definition contains `name`, `nodes` and `edges`. Node IDs are unique safe identifiers. Supported types: `discovery`, `inventory`, `vulnerability_assessment`, `validation`, `evidence_collection`, `reporting`, and `approval`. Edges are `{ "from": "node-a", "to": "node-b" }`. Cycles, unknown node types, invalid references, oversized configs, timeouts outside 5–3600 seconds, retries outside 0–3 and invalid conditions are rejected. Conditions are restricted to prior node result fields `status`, `count`, or `changed`.

Example:

```json
{
  "name": "Daily authorized inventory review",
  "nodes": [
    {"id":"inventory","type":"inventory","timeout_seconds":120,"retries":1,"config":{}},
    {"id":"evidence","type":"evidence_collection","timeout_seconds":120,"retries":0,"config":{}},
    {"id":"review","type":"approval","timeout_seconds":60,"retries":0,"config":{}}
  ],
  "edges": [{"from":"inventory","to":"evidence"},{"from":"evidence","to":"review"}]
}
```

## Scheduling and event triggers

Schedules support 60–43,200 minute intervals. The scheduler rechecks authorization on each run. Asset-change events can queue only workflows made entirely of read-only discovery, inventory, evidence and approval nodes. More intrusive assessments are never automatically triggered. Disable schedules when an engagement pauses or ends.

## Approval and cancellation

Validation, approval and report nodes pause a run and create a 24-hour approval request. Only project owners/reviewers may decide. Rejection stops the workflow. Approval resumes after a fresh authorization check. Cancellation is available for queued, running and waiting runs. Node attempts, statuses and run outcomes are stored for review.

## Plugin SDK and trust

`backend/app/plugin_sdk_r16.py` defines the Python typing protocol for adapters. `examples/plugins/inventory_manifest.json` shows the declarative manifest format. The registry accepts only API version 16, semver versions, allowlisted read-only permissions and capabilities, and HMAC signatures created with `SENTINEL_PLUGIN_TRUST_KEY` (32+ characters). Signatures cover canonical manifest JSON excluding only `signature` (the trusted-source claim is also signed); `trusted_source` is separately constrained to the supported source labels. This is a local trust-key scheme, not public-key code signing. DEV1 stores plugin manifests only: it does not dynamically import or execute third-party plugin code. External adapters must be separately reviewed, sandboxed and implemented before execution can be enabled.

## Webhooks and CI/CD

Set `SENTINEL_WEBHOOK_MASTER_KEY` (32+ chars) to create inbound webhook secrets. The secret is shown once and deterministically derived using a per-hook random salt and master key; only its hash and salt are stored. Send `X-Sentinel-Timestamp` (Unix seconds) and `X-Sentinel-Signature: sha256=<HMAC-SHA256(secret, timestamp + '.' + raw_body)>`. Requests older than five minutes, bodies over 256 KiB, invalid signatures and unsubscribed event types are rejected. Each webhook payload must include a stable `event_id`; duplicate event IDs for the same project/type are idempotently acknowledged without creating another event. CI security-check events require `SENTINEL_CI_WEBHOOK_KEY` (32+ chars), use the same signature scheme, and are recorded as metadata only; they do not launch assessments.

## Workers

Worker registration is admin-only. Tokens are displayed once and stored as hashes. Workers require an explicit project assignment and capability match. Worker leases last five minutes; the server revalidates project authorization before claim and completion. R16 DEV1 API is loopback-only, so workers must run on the same host/trusted local interface. Remote network worker transport, mTLS, hardware-backed identity and operating-system sandboxing are not implemented. Worker dispatch is restricted to read-only inventory/evidence workflows.

## API

All operator routes use the R15 bearer session. Project routes also require project membership and a currently approved, unexpired authorization document. The API remains loopback-only. `/api/r16/openapi` returns the R16 endpoint/security summary; the full FastAPI OpenAPI document is available at `/openapi.json` on the local server.

## Environment

- `SENTINEL_PLUGIN_TRUST_KEY`: required for signed plugin manifest registration; 32+ characters.
- `SENTINEL_WEBHOOK_MASTER_KEY`: required for inbound webhook secret derivation; 32+ characters.
- `SENTINEL_CI_WEBHOOK_KEY`: required for CI webhook authentication; 32+ characters.

## Limitations

R16 DEV1 is a local development checkpoint. No remote worker network, plugin code execution, container/OS sandbox, outbound webhook delivery/retry worker, enterprise SSO, distributed database locking, or production scheduler HA is provided. Workflow handlers are safe data summaries, not full automation adapters. Do not expose the loopback API using a reverse proxy or port forwarding. A production deployment requires a separately reviewed remote architecture, TLS/mTLS, hardened secret storage, OS isolation, concurrency/lease recovery, backup/restore testing and penetration testing.
