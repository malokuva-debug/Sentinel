# R4 status — development candidate

## Implemented in this candidate

- Kali/Debian family, release/rolling, kernel, architecture, desktop environment, Python, Node/npm, pipx, Docker, Podman, Ollama, root/sudo, memory, disk, CPU, GPU, network, Wi-Fi/Bluetooth interface and APT repository-cache detection.
- Fixed tool registry with install source, expected version, executable discovery, version probe, dependencies, missing-dependency state and compatibility classification.
- Selective installation/update profiles and repository refresh jobs through an optional restricted root broker.
- Persisted asynchronous jobs, job history, WebSocket output events, cancellation, timeouts, bounded logs and SHA-256 artifact records.
- Root refusal for the API, loopback HTTP/Host checks, argument-array subprocess execution and per-child CPU/address-space/file-size/open-file limits.
- R3-compatible database migration path, shared assets/evidence tables and finding linkage, legacy-target and approved-wireless backfill, foreign-key enforcement on every connection, online backup, guarded restore, integrity checks and audit-chain validation.
- Tool Manager, Job Monitor and System Health frontend pages.
- Existing R3 authorization, scanner and wireless modules retained.

## Verified locally

- Python compilation.
- Unit and integration tests: **55/55 passed** in the Debian 13 build container.
- Shell syntax for installer.
- SQLite DDL/upgrade/backup tests using Python's standard SQLite library.
- Kali compatibility harness based on mocked OS-release/runtime data.

## Not verified / remaining release gates

- No Kali 2026.3 host or physical Wi-Fi/Bluetooth hardware was available in the build environment.
- No ARM64 host was available.
- Frontend dependency installation and production Vite build were not possible because external DNS/network access was unavailable. TypeScript's global compiler reports missing React/Lucide modules, so this is not a successful frontend build.
- The optional root broker has not been run against a real Kali APT configuration. FastAPI API/database integration tests pass locally, but must be repeated on Kali after installation.
- The broker is intentionally package-management-only. It is not a general privileged scanner runner; existing scanners continue to run under the unprivileged API user.
- Job queue currently handles tool installation/update and repository refresh; assessment scans retain the established R3 scan manager and history tables. A unified scanner/job abstraction remains future work.
- Some upstream-only tools (Ollama, testssl.sh, ZAP) are discoverable but not installed by the privileged broker. PostgreSQL adapter/migrations are also future work; SQLite is the active database.

**Release classification:** R4 release candidate 2, not production-certified and not a claim of Kali 2026.3 compatibility verification.
