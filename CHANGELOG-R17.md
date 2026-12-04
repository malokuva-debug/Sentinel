# SENTINEL AI R17 — Final Audit / Release Candidate

- Audited cumulative R16 source and available R12 historical archive.
- Re-ran Python compilation and the full backend regression suite: 282/282 passed.
- Re-ran frontend TS/TSX syntax transpilation: 16 files, no syntax diagnostics.
- Attempted frontend TypeScript build and npm dependency installation; blocked by absent packages and npm registry DNS (`EAI_AGAIN`).
- Removed the runtime SQLite database and authorization-document directory from the source release. Runtime data is created locally by the installer.
- Hardened installer preflight with OS/architecture reporting, 3 GiB disk check, private data/log directories, reviewer secret generation/preservation and database initialization after dependencies.
- Added final security audit, security model, installation, upgrade, troubleshooting and tool compatibility documentation.
- Explicitly retained release-candidate status; no production certification or unsupported hardware compatibility claims.

## R17.1 — Universal API authentication boundary (partial)
- Added a global R15 session gate for legacy API routes, with explicit exceptions only for endpoints using their own limited authentication mechanism.
- Protected legacy scan and R4 job WebSockets with active session validation.
- Updated the main workspace and R4 console to send session credentials.
- Added security-boundary regression tests and R17.1 security documentation.
- This checkpoint does not yet complete route-level role/project/scope authorization, browser end-to-end validation or frontend production build.

## R17.1 DEV2 — Universal security remediation (partial checkpoint)
- Centralized session authentication across all 255 API operations, with 11 narrow public/independent-auth exceptions.
- Added secure cookie sessions, CSRF checks, persistent SQLite login rate limiting, session fixation protection and immediate logout revocation.
- Added central project membership/role/authorization expiry checks for project paths and mapped R6/R7/R15/R16 object routes.
- Filtered cross-project R4/R5 listings; made legacy targets/scans and unbound job streams administrator-only.
- Revalidated WebSocket sessions and project access during job streams; added cookie Origin validation.
- Pinned R7 DNS results at the connection backend, disabled automatic redirects and blocked prohibited IPv4/IPv6 address classes.
- Added 72 MiB request body cap, evidence MIME/filename validation, audit/AI secret redaction and schema migration 18.
- Updated browser workspaces to use HttpOnly cookie sessions rather than sessionStorage bearer tokens.
- Added operation-level endpoint policy matrix and security/remediation/test reports.
- 306 backend tests passed in four isolated batches; frontend syntax transpilation passed, but full typecheck/Vite build remains blocked by absent dependencies.
- Status remains DEV2 partial remediation; residual asset-scope review, browser E2E and independent security review remain open.


## R17.2 DEV1 — Unified Execution Engine (partial)
- Added a schema-19 persisted execution registry, atomic job/approval creation, idempotency, bounded workers and project quotas.
- Added explicit lifecycle, progress, structured result/error storage, timeout, cancellation, cooperative pause/resume, retry and no-auto-replay restart recovery.
- Added immediate authorization, exact target scope and independent approval revalidation; requester cannot approve their own job.
- Added append-only per-job hash-chained events, authenticated project-scoped API and revalidated WebSocket updates.
- Added R5–R16 adapter registrations; R5/R6/R7/R8/R9/R10/R11/R13/R14/R16 capabilities are individually described in `docs/R17_2_EXECUTION_ENGINE.md`; R12 performs static source analysis. Several are inventory snapshots, not fresh scans.
- Added the Execution Center UI and R17.2 lifecycle/API tests.
- 335 existing/new tests passed across isolated batches; full frontend build remains blocked by absent dependencies.
- R4 privileged jobs and legacy R16 schedules/webhooks/remote workers remain migration gaps. R17.2 DEV1 is not production-certified.

## R17.3 DEV1 — Operational Tool Integration (partial)
- Replaced name-only tool catalog checks with 67 typed adapter records covering recon/DNS, web, vulnerability/SBOM, infrastructure, database, wireless, identity, code security/reverse engineering and local AI dependencies.
- Each local adapter now declares supported OS, expected version, dependencies, operations, typed argument schema, output/error parser IDs, safe diagnostic argv, timeout/resource limits and authorization requirements.
- Added absolute executable path, detected version, dependency and platform checks, executable identity verification, compatibility result and bounded safe local diagnostic output parsing.
- Added explicit malformed output, nonzero exit, timeout, output overflow and wrong executable identity states. Python HTTPX CLI is not misidentified as ProjectDiscovery httpx.
- Added typed operation validation; arbitrary argv/shell execution is not exposed. Existing install profiles remain constrained by the privileged broker package allowlist; discovery never installs packages.
- Added remote crt.sh/OSV/NVD/CISA KEV/GitHub Advisory source catalog, explicitly marked not tested because no outbound request or credentials were checked.
- Added R4 Tool Manager compatibility/adapter status details and remote source status display.
- Added parser smoke tests for Nmap, testssl and Nuclei output shapes.
- Debian 13 x86_64 host audit: 67 local adapters; 8 executables detected; 7 fixed local diagnostics passed; one wrong executable identity (Python HTTPX CLI); 58 missing; one Windows-only executable unsupported on Linux.
- Backend tests: 349 unique test cases passed in isolated batches; Python compilation and 17-file TS/TSX syntax transpilation passed. Full Vite/type build and monolithic unittest discovery were not completed.
- Kali 2026.3, ARM64, physical wireless, live target scans, remote intelligence feeds, cloud/DB/LDAP/Kerberos/cluster integrations and live Ollama were not tested. R17.3 DEV1 remains a partial development checkpoint.
