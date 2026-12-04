# R17.16 DEV1 — Autonomous Operations Foundation

- Added a live, bounded active HTTP baseline adapter using the existing pinned R7 HTTP transport.
- Added exact-scope preview and explicit operator acceptance bound to authorization hash, scope, exclusions, protocol and authorized asset inventory.
- Revalidated authorization, scope, asset inventory, reviewer approval and acceptance digest before active requests.
- Added R17.16 API endpoints for capability catalog, preview, job submission and responsible-disclosure report generation.
- Added an Autonomous Operations frontend workspace for project selection, scope preview, exact acceptance, job status and JSON report export.
- Added report hashing and explicit separation of observations from confirmed exploits.
- Reused schema 23, existing R17.2 execution approval and existing append-only audit/event chains; no DB migration.
- No unrestricted exploitation, stealth, persistence, credential attacks, destructive actions or data extraction were added.
- Verification: 13 R17.16 tests; 67 combined R17.16/R17.2/R17.12–15 tests; 62 R17.4/R17.5/security-boundary tests; Python compilation and route registration passed.
- Frontend build and live external-target acceptance remain unverified; see `docs/R17_16_AUTONOMOUS_OPERATIONS.md`.

## DEV2 — Active read-only web/API discovery
- Expanded the per-asset active workflow from one root GET to a maximum of eight bounded GET/OPTIONS requests: root baseline, CORS preflight, robots.txt, sitemap.xml, security.txt, OpenAPI JSON, Swagger JSON and API docs.
- Added controlled CORS Origin-reflection observations and public API-description resource classification. These remain observations, not confirmed vulnerabilities.
- Revalidates authorization expiry, approval, scope, asset inventory and acceptance digest before every request.
- Advances the acceptance test-profile digest to v2, requiring operators to repeat acceptance for the expanded activity.
- Added tests for fixed-path allowlisting, CORS classification, multi-request execution and expired-authorization blocking.
- No exploit payloads, authentication attempts, mutation, redirects or data extraction.
