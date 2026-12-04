# SENTINEL R17.10 — Full Source Audit

**Audit baseline:** `SENTINEL_AI_R17_9_DEV1.zip`  
**Baseline SHA-256:** `eb47cc9498c91abcd7a93e45d11fe8f98a337021aa3ba475322485061d43f735`  
**Audit environment:** Debian GNU/Linux 13 (trixie), amd64, Linux 6.18.57, Python 3.13.5, Node 22.16.0, npm 10.9.2.  
**Decision:** NOT CERTIFIED — do not deploy as a production release.

## Scope and method

Inspected the complete cumulative R17.9 source archive, including the R3–R17 historical manifests/changelogs, current backend, frontend source, database/migrations, packaging and installer, tests, launchers, systemd units, broker, workers, plugins, and release documentation. The source tree contains 36 backend Python modules, 19 frontend source files, 12 packaging files and 34 Python test modules. The audit used source inspection, test execution in bounded batches, compilation, shell validation, route/test inventory, static secret-pattern scanning, environment inspection and a small isolated SQLite microbenchmark.

This is an internal source and test audit. It is not an independent third-party penetration test, code review, or supply-chain attestation.

## Architecture and boundaries

- FastAPI backend and SQLite persistence; schema currently at 22 with additive migration history and integrity checks.
- React/TypeScript/Vite frontend source; intended production assets are served same-origin by FastAPI after build.
- Session-based authentication, role/project membership checks, independent reviewer controls and authorization-document validity/status checks.
- Unified job execution engine, persistent queue/retry/recovery, bounded process runner and tool registry.
- Local AI analyst is analysis-only; evidence grounding and prompt-injection controls are present in the R14/R17.7 modules.
- Tool adapters cover web, infrastructure, wireless, source/dependency/binary analysis, identity and forensics workflows.
- R17.8 adds workflow orchestration, signed plugin metadata/SDK, mTLS worker gateway/agent, outbound webhook outbox and CI event verification.
- R17.9 adds OS preflight, service-account installation, systemd/fallback service files, configuration validation, production static-asset serving and lifecycle operations.

## Component review

| Area | Source review | Test evidence | Audit finding |
|---|---|---|---|
| Architecture/API | Cumulative API and modular backend inspected | API and module regression suites | No full independent design review |
| Authentication | Session/login, cookies, CSRF, rate limits, logout inspected | Session, expiry, fixation, rate-limit and unauthenticated-route tests | Test-backed; no external identity provider certification |
| Authorization | Role, membership, project, reviewer, admin and client boundaries inspected | Cross-project, operator/reviewer, admin-only and API auth matrix tests | Test-backed; no formal proof |
| Scope/authorization | Exact asset scope and document status/expiry/revocation inspected | Out-of-scope, related-asset, expired/revoked and worker result tests | Test-backed |
| Database | SQLite connection, migrations, audit chain, backup/restore code inspected | Migration, integrity, audit and R17.9 lifecycle tests | SQLite only; production scale not certified |
| Tool adapters | Web, recon, infrastructure, wireless, source, identity, forensics inspected | Adapter-specific validation and safety tests | Hardware-dependent paths unverified |
| Execution engine | Process runner, queue, retry, cancellation, dead-letter and worker paths inspected | Timeout, cancellation, retries, duplicate prevention and job tests | Load and multi-host recovery unverified |
| AI | Context redaction, evidence grounding, prompt-injection handling inspected | Prompt injection and policy evaluation tests | Model/provider behaviour not comprehensively tested |
| Secrets/logging | Redaction, config validator, audit and log filtering inspected | Redaction tests; source pattern scan | Static scan only; no external secret-scanner certification |
| Uploads | Project-scoped evidence, MIME/filename validation and archive handling inspected | Traversal, MIME, size and archive-link tests | Production filesystem/volume tests not run |
| Network/SSRF | URL validation, DNS pinning, redirect policy and remote mode inspected | Loopback/private/DNS-rebinding and redirect tests | Live adversarial network test not performed |
| WebSockets | Session, Origin, project membership and revalidation inspected | Missing session, bad Origin, nonmember and revoked-session tests | Browser end-to-end not run |
| Plugins | Signature, trust, grant, schema and bwrap-only isolation inspected | Signature/schema/fail-closed/crash tests | `bwrap` absent; actual isolated execution unverified |
| Workers | Certificate binding, HMAC proxy, assignment, leases and revocation inspected | API harness tests for claim, lease, revocation and duplicate prevention | Real mTLS handshake and remote host not tested |
| Installer | Preflight, profiles, private config, service, backup/restore/uninstall inspected | 11 isolated deployment tests; shell and systemd parser checks | No clean host install or real upgrade |
| Frontend | 19 source files, routes, API integration and Vite config inspected | Syntax-only transpilation and backend static route fixture | Production build fails; browser tests blocked |

## Critical findings / release blockers

1. **Frontend release build is blocked.** `frontend/package-lock.json`, `frontend/node_modules` and built `frontend/dist` are absent from the archive. `npm run build` fails at `tsc -b` with missing React, React DOM and Lucide modules/types, followed by cascading JSX/type errors. `npm install --ignore-scripts --no-audit --no-fund` timed out at 180 seconds. The source cannot currently produce a reproducible production frontend bundle in this environment.
2. **Installer has not been exercised end-to-end on a clean target.** R17.9 lifecycle operations have isolated temporary-directory tests only. Actual clean install, existing R17.8 service upgrade, interruption/SIGKILL recovery, systemd service operation and disconnected/offline install remain unverified.
3. **No Kali or ARM64 certification.** The only observed host is Debian 13 amd64. No Kali Rolling or ARM64 host/VM was available.
4. **Plugin sandbox not exercised.** `bwrap` is not installed. Code paths are designed to fail closed; a real sandboxed benign plugin and adversarial process/output tests remain outstanding.
5. **No independent security review.** Tests and static source inspection do not establish absence of vulnerabilities.
6. **No real remote worker or webhook deployment.** Worker TLS/certificate logic and outbound webhook/CI logic were tested with harnesses/mocks, not live remote infrastructure/providers.
7. **Frontend browser acceptance is blocked.** Chromium 144 is present, but there is no production bundle and no browser E2E suite result; mobile/desktop layouts, button workflows and permission-denied states are not certified.

## Security test coverage

Existing tests explicitly cover:
- Authentication boundary for API operations, session expiry/fixation, logout, CSRF, login throttling and WebSocket session requirements.
- Cross-project membership denial, admin-only operations, reviewer/operator separation and client restrictions.
- Expired/revoked authorization documents, revoked approvals and scope/asset membership revalidation.
- SQL injection-style login input, evidence filename/path traversal, malformed/oversized requests and archive traversal/link detection.
- SSRF private/loopback blocking, DNS pinning/rebinding and redirect controls.
- WebSocket Origin restriction, membership checks and session revocation during streaming.
- Prompt-injection detection/neutralization, AI context redaction and evidence grounding.
- Plugin signature/schema validation, sandbox-unavailable fail-closed behaviour and crash containment.

The tests are automated application tests, not a substitute for an independent adversarial penetration test. No broad fuzzing campaign or external scanner run is claimed.

## Static secret scan

A local high-confidence pattern scan examined 253 text/source files and found zero matches for PEM private-key headers, AWS access-key IDs, common GitHub token prefixes and long literal Bearer credentials. This is not proof that no secrets exist: entropy-based and provider-specific scans, binary scanning and runtime/config scans were not performed.

## Environment

- OS: Debian GNU/Linux 13 (trixie), version 13.3.
- Kernel: Linux 6.18.57, x86_64.
- Architecture: x86_64 / amd64.
- Python 3.13.5; pip 25.1.1.
- Node.js v22.16.0; npm 10.9.2.
- Global TypeScript compiler 5.8.3 (project requests 5.7.2); Vite not installed globally.
- Chromium 144.0.7559.96.
- systemd 257.9 and `systemd-analyze` present; no active systemd manager in this execution environment.
- GCC 14.2.0.
- Visible resources: 3 logical CPUs, approximately 5.8 GiB RAM; `/mnt/data` overlay approximately 32 GiB.
- `bwrap`: absent.

## Performance microbenchmark (not a product load test)

On this host, an isolated temporary SQLite DB initialized schema in 0.0536 s; inserted 10,000 rows with 1 KiB payloads in 0.1168 s; count query took 0.002311 s; a non-indexed equality lookup took 0.00325 s. Database file size was 14,843,904 bytes. Python process RSS after the run was approximately 102.49 MiB. These are single-run synthetic measurements, not concurrency, large-asset, large-scan-output or production workload guarantees.

## Test totals

- Backend regression modules: 411 passed, 0 failed, executed in five bounded batches.
- R17.9 deployment tests: 11 passed, 0 failed.
- Total executed unit/regression tests: **422 passed, 0 failed**.
- Python compilation and shell syntax: passed.
- systemd unit parser validation: passed with temporary executable-path fixtures.
- Full frontend production build: **FAILED / BLOCKED** as described above.
- An initial monolithic `unittest discover` run exceeded the 300-second command limit; every backend module was subsequently executed in the five bounded batches and all batches completed successfully. Deployment tests were run separately.

## Release decision

**NO-GO.** Do not label this source production-ready or issue a final certified release. A source/audit checkpoint may be distributed for review, but must retain the `AUDIT1 / NOT CERTIFIED` designation. The next release gate is a reproducible locked frontend build, followed by clean Debian/Kali amd64 installation/upgrade/interruption tests, plugin sandbox tests, real service and browser E2E tests, then available ARM64 targets and an independent security review.
