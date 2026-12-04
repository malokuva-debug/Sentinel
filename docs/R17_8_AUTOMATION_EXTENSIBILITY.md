# SENTINEL R17.8 — Automation and Extensibility

**Release:** 17.8.0-dev1  
**Baseline:** R17.7 DEV1  
**SQLite schema:** 22 (additive migration from schema 21)  
**Classification:** backend-tested development checkpoint; not production-certified

## Architecture

R17.8 continues the R16 workflow model and R17.2 unified job engine. A workflow run is no longer executed by the legacy R16 in-process node loop. The run is converted into one `r16.workflow_execute` job and submitted to the persisted R17.2 queue. It remains `authorization_pending` until a reviewer other than the submitting operator approves it. The job engine revalidates the current project authorization, approval, exact asset scope and dependencies before dispatch and again at worker completion/renewal.

The legacy R16 approval endpoint is retired for workflow runs. There is no AI, CI, plugin or worker route that can create an approval or approve its own job.

## A. Workflow handlers

The workflow validator and unified adapter support all eight requested node types:

| Node | Handler |
|---|---|
| `discovery` | Authorized project asset inventory, with optional configured safe TCP discovery |
| `inventory` | Existing project asset/service inventory adapters |
| `vulnerability_assessment` | Existing findings inventory, or explicitly configured R6 local dependency assessment adapter |
| `web_assessment` | Existing web evidence inventory and optional bounded safe HTTP request adapter |
| `infrastructure_assessment` | Existing infrastructure evidence inventory and optional bounded TCP connect/TLS metadata adapter |
| `code_analysis` | R12 static source analysis against supplied workflow input files; source is not executed |
| `evidence_collection` | Project evidence metadata and linked assessment evidence collection |
| `report_generation` | Creates an unpublished R15 report draft; does not publish or distribute it |

Each node has a bounded timeout, declared dependencies, condition and typed configuration. Per-node retries are accepted only for explicitly idempotent node types. A node with no retry allowance cannot be retried merely because another node in the workflow is retryable. Completed nodes are not repeated when a later idempotent node is retried.

The workflow UI now exposes all eight node types, a JSON input editor for code analysis, run state and the independent R17.2 approval decision. It does not present the retired in-workflow `approval` node as an execution authorization mechanism.

## B. Queue and reliability

- Jobs and dependencies persist in SQLite; duplicate idempotency keys return the original job.
- Local queue recovery only dispatches `execution_mode=local`. Worker jobs remain in the database until a registered assigned worker claims them.
- A durable queue feeder reloads due jobs, including retries scheduled before a restart. `next_attempt_at`, `attempt_count` and `max_attempts` are persisted.
- Queue capacity does not discard work; jobs remain queued until capacity is available.
- A conditional database state transition atomically claims local jobs, preventing two local workers from executing the same queued row.
- Dependency state is rechecked before dispatch. Failed prerequisites block dependent jobs.
- Retry delays use bounded exponential backoff. Exhausted retries enter the dead-letter table. Replay creates a new job and requires a new independent approval.
- Cancellation invalidates active worker leases. Running local tasks are cooperatively cancelled; restart marks interrupted in-flight local work failed rather than blindly replaying non-idempotent operations.
- Project concurrency and active-job quotas remain enforced.
- Schedule acquisition uses a persistent compare-and-set lock with expiry and token-checked release. Asset-change events are deduplicated by unique event key.

## C. Plugin SDK and isolation

SDK version `1.0.0`, API version `17.8`.

The signed manifest declares plugin ID/version, API/SDK compatibility, signing key ID, ZIP SHA-256, entrypoint, capabilities, permissions, input schema, output schema and Ed25519 signature. Schemas are recursively checked with bounded nesting, property counts, string sizes and array sizes. Registration verifies the signing key and signature; package installation verifies the signed digest. Trust keys, plugin packages, grants and plugin revocations have audit records.

A project grant must include every manifest-declared capability and permission and remain unexpired. Plugin execution is submitted as an R17.2 job and still requires independent reviewer approval. The adapter rechecks plugin trust, revocation and grant state at execution time.

Third-party code is never imported into the privileged SENTINEL process. The only execution path is bubblewrap (`bwrap`) with:

- unshared namespaces and no network namespace access;
- read-only plugin package and read-only JSON input;
- bounded tmpfs-only `/work` and `/tmp` (no writable host directory bind);
- sanitized environment (no inherited SENTINEL secrets);
- CPU, address-space, file-size, descriptor, process and core-dump limits;
- bounded stdout/stderr, execution timeout and process-group termination;
- JSON-only stdout output checked against the declared output schema.

If bubblewrap is missing, isolation cannot be created, the process crashes, output exceeds limits or output is invalid, the plugin job fails. There is no host-process fallback. Plugins receive only the explicit JSON input supplied to the job; no general host API or project database handle is exposed in this SDK release. Their output remains untrusted plugin data.

## D. Worker identity and transport

A worker has a stable registered identity, explicit capability allowlist, project assignment and enrolled client certificate fingerprint. Enrollment issues a short-lived bearer credential bound to that fingerprint. Revoking the worker, credential or project assignment invalidates active leases.

The API remains loopback-only. `tools/sentinel-worker-gateway-r178.py` is a separate TLS gateway that:

1. requires a client certificate validated against the configured client CA;
2. exposes only worker heartbeat, claim and lease heartbeat/completion paths;
3. forwards only to the loopback SENTINEL API;
4. strips client-supplied proxy assertions and signs the verified certificate fingerprint, request path and short timestamp with `SENTINEL_WORKER_PROXY_SECRET`.

The API accepts that assertion only from a loopback peer, within a 30-second timestamp window, with a valid HMAC and matching enrolled fingerprint. Worker claims are also checked transactionally against active worker credentials, project assignment, project status, current authorization, independent approval, exact in-scope asset, declared capability and dependencies. One active lease per worker and at most four active worker leases per project are allowed. Leases last three minutes and the reference agent renews them every 60 seconds.

The included `tools/sentinel-worker-r178.py` agent supports only:

- `r8.tcp_assessment`: bounded TCP connect and TLS metadata; it sends no application payload;
- `r7.safe_http_request`: bounded safe HTTP methods, pinned DNS resolution and no redirects.

It checks the exact authorized asset and approved scope locally before connecting. It cannot execute shell commands, arbitrary tools, scripts or plugins. Remote results are explicitly marked untrusted observations and require review.

### Worker deployment

1. Configure `SENTINEL_WORKER_PROXY_SECRET` (at least 32 random characters) for the API and gateway.
2. Create a gateway server certificate and a worker client CA/certificate. Enroll the worker client certificate in SENTINEL and assign the worker to the project.
3. Start the gateway from the project root:

   ```bash
   python tools/sentinel-worker-gateway-r178.py \
     --host 0.0.0.0 --port 8443 \
     --cert gateway.crt --key gateway.key --client-ca worker-ca.crt \
     --api-url http://127.0.0.1:8765
   ```

4. On the worker host, set `SENTINEL_WORKER_TOKEN` to the one-time enrollment token and run:

   ```bash
   python tools/sentinel-worker-r178.py \
     --url https://gateway.example:8443 --worker-id WORKER_ID \
     --cert worker.crt --key worker.key --ca gateway-ca.crt
   ```

5. Submit only one of the two supported worker job types, bind it to the exact asset ID and set `execution_mode` to `worker`. The normal independent approval flow still applies.

Do not expose the main API port to the network. Restrict gateway firewall ingress to the worker network and protect CA private keys and the proxy secret.

## E. Webhooks and CI/CD

Outbound webhooks are HTTPS-only, reject credentials, non-443 ports and private/reserved DNS destinations, pin the resolved address for the TLS request and do not follow redirects. Payloads carry stable event IDs, timestamps and HMAC signatures. The persistent outbox has a compare-and-set delivery lock, per-hook attempt logs, bounded retries and dead-letter state. Receivers should deduplicate by event ID.

Inbound CI integrations support GitHub Actions (`X-Hub-Signature-256`), GitLab CI (`X-Gitlab-Token` plus event UUID) and a generic timestamped HMAC format. Event IDs are hashed for replay storage. Payloads are reduced to bounded metadata and common secrets are redacted. CI events are recorded only: they do not create assessment jobs, change scope, grant permissions or approve execution.

Set `SENTINEL_WEBHOOK_MASTER_KEY` before creating CI integrations or outbound webhook secrets. Secrets are shown only at creation. Disable and recreate integrations after master-key rotation.

## API surface

- R16 workflow create/update/run/list/detail and schedule routes; runs are submitted to the R17.2 engine.
- R17.2 job submission now accepts `execution_mode=local|worker` and exposes approve/reject/cancel/retry/dead-letter operations.
- R17.8 plugin trust-key, manifest registration, package upload, grant, execution and revocation routes.
- R17.8 worker registration, certificate enrollment, project assignment/revocation, heartbeat, claim, lease renewal and completion routes.
- R17.8 outbound webhook create/list/disable and CI integration create/list/disable/event routes.

## Verification and limitations

The R17.8 regression run passed **411 tests across 33 test modules in five bounded batches**. Python compilation, OpenAPI route checks, a fresh schema-22 migration/integrity check, worker/gateway CLI help and TypeScript/TSX syntax transpilation passed.

Not verified in this build environment:

- No `bwrap` executable is installed; the plugin execution path was tested for fail-closed behavior and crash handling, not with a real isolated plugin process.
- No live mTLS certificate handshake through the gateway or remote worker deployment was performed. Worker identity, certificate binding, proxy HMAC and lease logic were exercised through API tests/mocks.
- Outbound webhook transport was tested with a mocked HTTPS delivery function, not a real external receiver. GitHub/GitLab signatures were tested locally, not against live CI providers.
- `npm run build` is blocked because React, React DOM, Lucide and their type declarations are absent from `frontend/node_modules`. All 18 TS/TSX source files passed syntax transpilation, but full TypeScript semantic checking and Vite production bundling remain unverified.
- Windows, macOS, ARM64, multi-host PostgreSQL deployment and production load testing remain unverified.

This is a development checkpoint, not a production security certification. Review the compatibility and test reports before enabling remote workers or third-party plugins.
