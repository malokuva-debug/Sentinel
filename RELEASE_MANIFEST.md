# SENTINEL AI R4 release manifest

- Version: `4.0.0-rc.2`
- Packaging checkpoint: `SENTINEL_AI_R4_RC2.zip`
- Reverification date: 2026-11-26
- Release class: R4 release candidate 2; not production-certified.
- Primary target: Kali Linux Rolling, with Kali 2026.3 as the initial compatibility fixture; Debian-family detection is also included.
- Build/test host: Debian GNU/Linux 13 (trixie), x86_64.

## Verified in this build environment

- 55/55 Python unit, integration and regression tests passed on 2026-11-26.
- `FastAPI` application import passed from the packaged backend.
- `bash -n` passed for `install.sh`, `sentinel`, and `packaging/install-privileged-broker.sh`.
- Python source compilation passed.
- Shell syntax passed for `install.sh`, `sentinel` and `packaging/install-privileged-broker.sh`.
- TypeScript syntax transpilation passed for `App.tsx`, `R4Console.tsx` and `main.tsx`.
- Backend imports passed from the same package working directory used by the launcher.
- SQLite migration tests cover fresh R3 schema and DEV3 v1/v2/v3 checksum compatibility, R3 data retention, shared asset/evidence backfill, foreign keys, audit chain, backup and restore.

## Explicitly not verified

- Full frontend dependency install, TypeScript typecheck and Vite production build. A direct `tsc --noEmit` attempt fails because React, React DOM and Lucide packages/types are not installed; npm package retrieval is unavailable in this environment.
- Installation or runtime on a physical Kali 2026.3 host.
- ARM64 host testing.
- Physical Wi-Fi/Bluetooth hardware testing.
- Live root broker installation and real Kali APT package operations.
- PostgreSQL adapter and unified scanner/job queue; SQLite and the retained R3 scan manager remain active.

Do not interpret compatibility fixtures, mocks or source-level checks as physical Kali or hardware certification. See `BUILD_STATUS.md`, `docs/R4_STATUS.md` and `docs/COMPATIBILITY_MATRIX.md` for the detailed verification record.


## R6 DEV1 superseding development checkpoint

The R6 artifact is `SENTINEL_AI_R6_DEV1.zip`, with additive database migration 6.
It includes project-scoped vulnerability lifecycle/risk/evidence, NVD/FIRST/CISA
intelligence cache, scanner adapters and the Vulnerability Intel workspace. See
`R6_DEV1_MANIFEST.md` and `docs/R6_VULNERABILITY_INTELLIGENCE.md`. R6 DEV1 is not
production-certified; scanner runtime and Kali validation remain outstanding.

## R7 DEV1 superseding development checkpoint

R7 DEV1 adds the scoped web/API assessment workspace on top of R6 DEV1, including migration 7, redacted HTTP history, optional exact-host mitmproxy capture, same-origin crawling, API inventory imports, test-role metadata, operator-recorded access comparisons, passive checks and R6 finding correlation. See `R7_DEV1_MANIFEST.md` and `docs/R7_WEB_API_SECURITY.md`. R7 DEV1 is not a complete active DAST engine or production-certified release.

## R9 DEV1 superseding development checkpoint

R9 DEV1 is packaged as `SENTINEL_AI_R9_DEV1.zip` with additive schema migration 9. It preserves the R3+ wireless APIs/data and adds the Wireless and Hardware Lab, Linux hardware capability inventory, cached Wi-Fi observations/history, reviewer-gated exact-device permissions, scoped BlueZ discovery/inspect/pair/connect, offline PCAP/PCAPNG analysis and evidence export, offline I/Q FFT spectrum analysis, and manual NFC/IoT inventory evidence. See `R9_DEV1_MANIFEST.md`, `R9_TEST_RESULTS.txt` and `docs/WIRELESS_LAB.md`. R9 DEV1 is not physical hardware-certified; GATT, live SDR acquisition, live NFC reading and protocol-native IoT audits remain incomplete.

## R10 DEV1 superseding development checkpoint

R10 DEV1 is packaged as `SENTINEL_AI_R10_DEV1.zip` with additive schema migration 10. It preserves R3–R9 functionality and adds normalized identity inventory, read-only Active Directory LDAPS/GSSAPI discovery, fixed read-only Entra/AWS/GCP CLI integrations with tenant/account/project identity checks, Windows local identity inventory, identity graph, conservative risk findings, remediation tracking and exact-target reviewer permissions. See `R10_DEV1_MANIFEST.md`, `R10_TEST_RESULTS.txt` and `docs/R10_IDENTITY_DIRECTORY_SECURITY.md`. R10 DEV1 is not production-certified; physical directory/cloud/Windows validation and the frontend production build remain outstanding.

## R17.2 DEV1 superseding development checkpoint

- Source checkpoint: `SENTINEL_AI_R17_2_DEV1.zip`.
- SQLite schema version: 19 (additive R18 → R19 migration).
- Adds the persisted shared job registry, independent reviewer approval records, per-job append-only hash-chained events, bounded local workers, project quotas, timeouts, cancellation, cooperative pause/resume, retry and restart recovery.
- Adds module adapters R5–R16 and the Execution Center UI. Adapter behavior and explicit non-coverage are documented in `docs/R17_2_EXECUTION_ENGINE.md`.
- R17.2 tests: 21 engine/API tests plus the R18→R19 migration/data-preservation test passed.
- Existing regression suite: 335 tests passed across isolated batches; a monolithic suite run exceeded the execution environment's time window.
- Frontend TS/TSX syntax passed for 17 files; Vite production build/typecheck blocked because dependencies are not installed.
- R4 privileged jobs and legacy R16 schedules/triggers/remote workers remain separate migration work. This is a partial development checkpoint, not production-certified.

## R17.3 DEV1 superseding development checkpoint

- Source archive: `SENTINEL_AI_R17_3_DEV1.zip`.
- Application version: `17.3.0-dev1`.
- Baseline: R17.2 DEV1; existing module implementations and unified execution engine preserved.
- Adds 67 local adapter specs, five remote intelligence source records, typed argument validation, executable identity/version/platform/dependency checks, safe local diagnostics and R4 Tool Manager compatibility display.
- Host matrix: Debian GNU/Linux 13 x86_64; 8 executables detected, 7 safe local diagnostics passed, one wrong executable identity (Python HTTPX CLI), 58 missing, one Windows-only unsupported.
- Backend tests: 349 across 28 modules, passed in isolated batches. Python compilation and 17-file TS/TSX syntax transpilation passed.
- Full frontend build is blocked by missing dependencies. Kali, ARM64, Windows host, live target tools, remote intelligence feeds, cloud/database/identity/hardware integrations and live Ollama remain untested.
- Partial development checkpoint only; not production-certified.
