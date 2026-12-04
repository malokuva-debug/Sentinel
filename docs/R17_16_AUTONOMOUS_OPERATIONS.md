# SENTINEL R17.16 DEV2 — Active Web/API Discovery

## Purpose
R17.16 DEV2 expands the first live active-validation workflow to the cumulative R17.15 source. It is deliberately additive and reuses the R17.2 persisted execution engine, R7 pinned HTTP transport, project authorization model and append-only audit chain.

## User workflow
1. An operator opens **Autonomous Operations** and selects an existing assessment project.
2. The preview endpoint displays the current approved authorization SHA-256, project scope, every registered authorized in-scope asset, the web targets that would be contacted, and the exact activity profile.
3. SENTINEL calculates a SHA-256 acceptance digest over the project ID, authorization document hash, scope and full authorized in-scope asset-ID set.
4. The operator must type the exact acceptance phrase that includes the current scope digest. Acceptance is appended to the existing tamper-evident audit chain.
5. SENTINEL creates one persisted R17.2 execution job per supported web asset. The existing independent reviewer approval remains mandatory for each job.
6. Before execution and again at adapter checkpoints, SENTINEL revalidates project authorization, expiry, reviewer approval, exact asset membership and the acceptance digest. A changed authorization, scope or asset inventory blocks execution.
7. The operator can inspect job status and request a disclosure report after all jobs reach a terminal state.

## New API
- `GET /api/r17.16/catalog`
- `GET /api/r17.16/projects/{project_id}/web-validation/preview`
- `POST /api/r17.16/projects/{project_id}/web-validation`
- `GET /api/r17.16/projects/{project_id}/disclosure-report`

## Active adapter
`r17.active_web_baseline` performs at most eight read-only requests per exact registered `web`, `domain`, `subdomain` or `host` asset:
- One root `GET` for security headers and server/technology banners.
- One `OPTIONS` CORS preflight using the reserved `https://sentinel.invalid` Origin.
- Six fixed `GET` probes: `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/openapi.json`, `/swagger.json` and `/api-docs`.

Every request revalidates the current approved and unexpired authorization, exact project scope, complete authorized asset inventory and the user's acceptance digest. It uses the existing R7 transport, which pins DNS resolution, enforces exact hostname matching, rejects prohibited address classes, disables redirects and redacts sensitive response metadata before retaining HTTP history. Redirect destinations are never followed.

The adapter records security-header observations, server banners, suspicious CORS Origin reflection, and whether common public metadata/API-description resources exist or are access-protected. Public docs, CORS signals and missing headers remain observations; none is proof of unauthorized access or compromise. No mutation methods, exploit payloads, credentials, authentication attempts or data-extraction requests are sent.

## Report
The disclosure-report endpoint refuses to generate a report while any associated job is queued, awaiting approval, approved, running or paused. After all jobs are terminal, it selects only jobs bound to the latest accepted scope digest, then compiles completed job observations, failed/blocked job counts, scope targets, limitations, a report SHA-256 and an explicit independent-human-review requirement. It reports zero confirmed exploits for this baseline workflow.

## Database and audit
- No schema migration; schema remains 23.
- Acceptance and report-generation events use the existing append-only, hash-chained `audit` table.
- Acceptance is bound to authorization SHA-256, project scope and the full in-scope authorized asset-ID inventory. The test profile digest was advanced to v2 so earlier DEV1 acceptance must be repeated.
- The execution job remains subject to the existing R17.2 independent reviewer decision and job event chain.

## Current limitations — important
- R17.16 DEV2 is an active read-only discovery slice, not the finished autonomous offensive platform. It does not yet execute SQL injection, XSS, SSRF, authentication/authorization bypass, exploit chains, database access verification, network service vulnerability PoCs, Wi-Fi or Bluetooth security tests.
- It does not parse or cryptographically verify the uploaded authorization PDF. The existing independent reviewer workflow still relies on a human checking issuer, signature, client authority, exact scope and validity metadata.
- No automatic vulnerability-database correlation or exploit research pipeline is connected to this first active workflow yet.
- The frontend TypeScript/Vite build could not be run in this environment because `frontend/node_modules` is absent. The UI changes are source-only until dependencies are installed and the build is verified.
- Live external target execution was not performed during development. All eight request slots were tested with a mocked HTTP transport; no third-party target was contacted.
- Existing R7 private-address policy remains in effect. Private lab targets require the existing explicit private-target configuration and exact approved project asset.

## Verification in this build environment
- R17.16 helper + active adapter tests: 15 passed (DEV2 final targeted run).
- Combined R17.16 + R17.2 + R17.12–R17.15 regression batch: 69 passed.
- R17.4 assessment orchestration: 10 passed; R17.5 infrastructure: 21 passed; R17 security-boundary suite: 31 passed on isolated verbose rerun.
- Python compile checks passed for all changed backend modules and tests.
- API route registration verified for all four R17.16 endpoints; adapter registration verified.
- FastAPI `on_event` deprecation warnings remain.
- No production certification or independent security review.

## Release status
**NO-GO / NOT CERTIFIED.** R17.16 DEV2 is an additive development milestone. It is not a general-purpose exploit engine and must not be represented as one.
