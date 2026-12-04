# Changelog — R17.8 DEV1

## Automation and extensibility
- Routed R16 workflows through the persistent R17.2 unified job engine and independent reviewer approval.
- Implemented discovery, inventory, vulnerability, web, infrastructure, code analysis, evidence collection and report-draft handlers.
- Added node-specific timeouts and idempotent retry policy.
- Added durable delayed retries, atomic local job claims, persistent queue feeder, dependency release, dead-letter replay with new approval and schedule locks.
- Added versioned plugin SDK contract, recursive JSON schema validation, Ed25519 trust keys, signed package digests, project grants, revocation and audit history.
- Added bubblewrap-only plugin sandbox with sanitized environment, no network, tmpfs-only writes, resource limits and bounded JSON stdout; no host fallback.
- Added worker certificate enrollment, short-lived bearer credentials, mTLS gateway, reference worker agent, project assignments, lease renewal, recovery and bounded HTTP/TCP worker capabilities.
- Added signed outbound webhook delivery outbox with locking/retry/dead-letter logs and GitHub/GitLab/generic signed CI event ingestion with replay protection.
- Updated workflow, execution, plugin, worker and integration UI.
- Additive SQLite migration to schema 22.

## Safety
- Every workflow and plugin job remains independently approval-gated.
- CI events never trigger assessments or approve jobs.
- Workers cannot claim unassigned projects or unsupported operations; results are untrusted observations.
- Third-party plugins never execute inside the privileged core process and fail closed without bubblewrap.

## Verification
- 411 backend tests passed across 33 modules in five batches.
- Python compilation, OpenAPI route checks, fresh schema migration/integrity, worker/gateway CLI help and TS/TSX syntax transpilation passed.
- Full Vite build, live bwrap execution, real mTLS deployment and external webhook/CI integrations remain unverified; see `R17_8_TEST_REPORT.md`.
