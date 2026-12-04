# R4 release candidate 2

## Added
- Extended Kali/Debian runtime and hardware/dependency diagnostics.
- Universal fixed tool registry, expected-version compatibility, missing-dependency detection and selectable install/update profiles.
- Optional restricted root APT broker with allowlisted operations/packages, trusted repository-domain checks, peer credential/syslog logging and cancellation.
- Persisted job queue, WebSocket output, progress, cancellation, error classes and bounded log artifacts.
- System Health, Tool Manager and Job Monitor pages.
- SQLite v4 migration with shared assets/evidence with R3 data backfill, online backup, reviewer-gated restore, FK/integrity checks and audit-chain validation.
- Non-root API startup requirement and loopback/Host enforcement.
- Updated installation and architecture documentation.

## Preserved
- R3 authorization and exact-host scope workflow.
- Existing scanner adapters and safe defaults.
- Wireless inventory and reviewer-gated Bluetooth behavior.
- DEV3 schema migration checksums and R3 database rows.

## Verification
- 55 unit/integration/regression tests pass in the Debian 13 build container.
- Kali 2026.3, ARM64, physical radios, live APT broker operations and full frontend build remain unverified.

## R5 DEV1 — 2026-11-26
- Added migration 5 project asset intelligence tables.
- Added strict-scope assessment projects, shared canonical asset inventory, relationships, graph data endpoint, snapshot change ledger and project export endpoints.
- Added Recon Workspace frontend.
- Added R5 asset parsing/scope boundary and API regression tests.
- This checkpoint intentionally excludes active recon execution and continuous discovery.
