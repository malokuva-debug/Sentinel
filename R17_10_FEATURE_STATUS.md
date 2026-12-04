# SENTINEL R17.10 Feature Classification

Classification reflects the evidence available in this audit, not a claim of production suitability.

Legend: **A** implemented and tested; **B** implemented but hardware untested; **C** implemented but externally untested; **D** partially implemented; **E** not implemented in this source; **F** verification failed.

| Feature/domain | Class | Evidence / limitation |
|---|---|---|
| Core FastAPI API and backend modules | A | Regression suite and compile checks pass |
| Session authentication, logout, expiry, CSRF and rate limits | A | Automated security boundary tests |
| Project/role authorization and membership | A | Cross-project, client, operator/admin/reviewer and route-boundary tests |
| Assessment authorization expiry/revocation and exact scope | A | Assessment lifecycle and security boundary tests |
| SQLite schema/migrations and audit chain | A | Migration/integrity and regression tests; no production DB scale certification |
| Persistent jobs, retries, cancellation and recovery | A | Job engine and concurrency/recovery regression tests; no load certification |
| Web/HTTP safety and SSRF controls | A | DNS pinning, private/loopback, redirect and scope tests; no external penetration test |
| Source/dependency/binary analysis | A | Unit fixtures and traversal/secret masking tests; no broad real-world corpus benchmark |
| AI analyst prompt-injection/evidence controls | A | Prompt-injection, grounding and policy fixtures; model/provider behaviour not fully certified |
| Wireless/Bluetooth/SDR inventory and operations | B | Logic and fixtures tested; physical adapters/radios not tested |
| Privileged broker | C | Unit/API tests and unit-file parser; live root broker not exercised |
| Plugin signature/grant/schema validation | A | Automated signature/schema tests |
| Plugin sandboxed execution | C | bwrap-only/fail-closed path tested; bwrap runtime absent, real plugin not run |
| Remote mTLS worker gateway and agent | C | API/harness tests; no live TLS handshake or separate host |
| Outbound webhook and GitHub/GitLab CI integration | C | Signing/replay/outbox harness tests; no external receiver/provider |
| Installer preflight/config validation/lifecycle helper | A | Isolated tests, shell syntax, systemd parser; not clean-host installation |
| Actual install/upgrade/interruption/offline lifecycle | D | Code paths exist; full target host scenarios not run |
| Production frontend assets | F | No lockfile/dist; `npm run build` fails on missing dependencies |
| Frontend TS semantic validation and browser E2E | F | Syntax-only transpilation is not semantic typecheck; no built app for browser testing |
| Kali Rolling amd64 runtime/install | C | Source aims at target; target environment not available, no support claim |
| Kali Rolling ARM64 runtime/install | C | No target environment or hardware test |
| Debian ARM64 runtime/install | C | No target environment or hardware test |
| Production load/performance and large data corpus | D | Only a small synthetic SQLite microbenchmark; no concurrency/load suite |
| Independent security certification | E | No independent auditor or formal certification performed |
| Exploit execution / intrusive active exploitation | E | Not part of the safe assessment adapters described in this source |

## Failed gates

- Full frontend production build and TypeScript semantic validation: F.
- Clean target installation and real upgrade/interruption: D (not run, not claimed).
- Kali/ARM64 compatibility certification: C (not tested).
- Real plugin sandbox, remote worker and external webhook deployment: C (not tested).

## Release interpretation

The backend has substantial automated test coverage. The overall product is not certified because critical frontend, installation, runtime isolation and target compatibility gates remain open.


## AUDIT2 continuation delta
- Deployment preflight now requires `frontend/package-lock.json` whenever a source frontend build is required.
- Installer now uses `npm ci` only; unpinned npm install fallback removed. Reviewed prebuilt frontend bundle remains supported.
- Installer staging excludes nested `__pycache__`, Python bytecode and TypeScript build metadata.
- No new runtime assessment/security feature or database migration was introduced.
- Status: frontend remains blocked because registry DNS failed with `EAI_AGAIN`; release remains NOT CERTIFIED.
