# SENTINEL R7 — Web Application & API Security (DEV1)

## Scope and status

R7 adds a project/asset-scoped HTTP assessment workspace, request/response history, optional mitmproxy capture bridge, same-origin GET-only crawler, route/form/JavaScript inventory, API definition import, test-identity metadata, operator-recorded role comparisons, passive web checks, finding lifecycle, and R6 correlation.

This is a **DEV1 controlled assessment implementation**, not a complete browser-interception suite or a full active DAST engine. It deliberately does not send exploit payloads. SQL injection, XSS, SSRF, traversal, upload handling, CSRF, open redirects, JWT validation, GraphQL authorization, WebSocket authorization, rate-limit behavior and object/function-level authorization require dedicated safe test plans and manual or separately approved test cases; R7 does not claim to have automatically tested those classes. Security-header, CORS, cookie-flag and generic server-error observations are passive signals only.

## Authorization boundary

Every R7 project endpoint revalidates that the project is active and its independently reviewed authorization document remains approved and unexpired. Each request/crawl/import/finding must reference an asset linked to the project. Network URLs must use the exact registered hostname; no wildcard or implicit subdomain expansion is accepted. Crawling is same-origin, bounded to 100 pages, GET-only and does not follow redirects. The HTTP request workspace only permits GET, HEAD and OPTIONS. Mutating methods are rejected. Redirects are returned to the operator but never followed automatically.

Private target addresses are denied by default. Internal authorized assessments require `SENTINEL_ALLOW_PRIVATE_TARGETS=1` in the local service environment and an exact in-scope project asset. Non-standard ports require `SENTINEL_ALLOW_NONSTANDARD_PORTS=1` and explicit engagement approval. Loopback and ephemeral ports are permitted only with `SENTINEL_TESTING=1` for isolated local fixtures. The API remains loopback-only.

## HTTP inspection and mitmproxy bridge

The built-in request inspector sends bounded safe-method requests and stores a redacted history. Safe-method replay is supported; operators can supply optional ephemeral headers at replay time so credentials are never recovered from or written back to history. The optional addon `tools/r7_mitmproxy_addon.py` can capture a local browser's proxy traffic into `/api/r7/projects/{project_id}/proxy/capture`. It requires `mitmproxy` to be installed separately and a strict hostname-to-asset-ID map:

```bash
export SENTINEL_PROXY_PROJECT_ID=12
export SENTINEL_PROXY_ASSET_MAP='{"approved.example":42}'
mitmdump -s tools/r7_mitmproxy_addon.py --listen-host 127.0.0.1 --listen-port 8081
```

Install/trust a mitmproxy CA only on a dedicated test browser/profile and only for an approved assessment. The addon forwards captures only for exact hostnames in the map. It redacts authorization, cookie, API-key and token-like fields before calling the loopback API. Do not proxy unrelated personal browsing through an assessment proxy. The addon is optional; no mitmproxy package or CA is installed automatically.

Sensitive header values and query-string values with token/secret/password/API-key-like names are not persisted. Token-like values in request/response bodies and imported JSON are redacted before storage. Captured bodies are truncated to bounded lengths. Never place unrelated real user credentials in test traffic.

## Crawler and API inventory

The crawler records same-origin pages, query parameter names, form actions/methods/field names, JavaScript references, status codes and 401/403 authentication-boundary hints. It does not submit forms or execute JavaScript. Route discovery is bounded and deduplicated.

API definitions can be imported as OpenAPI/Swagger, Postman collection, GraphQL operation inventory, SOAP operation inventory or WebSocket endpoint inventory. Imported definitions are inventory only; importing never sends API requests. SOAP/GraphQL/WebSocket records are operator-supplied JSON operation metadata, not full WSDL introspection, GraphQL schema introspection or WebSocket protocol fuzzing.

Test identities store only label, role, optional subject reference and notes. Passwords, bearer tokens, cookies and API secrets are rejected from identity notes and are never managed by the identity store. Role comparison records are operator-observed status/allow-deny outcomes; they do not prove an authorization flaw.

## Checks and finding model

The currently executable checks are passive: HSTS, content-type options, frame policy, referrer policy, cookie flags, permissive CORS combination, generic HTTP 5xx observations, reflected-parameter indicators, database-error signatures, external redirect observations, CSRF-field heuristics, file-upload surface inventory, and SSRF/path-like parameter inventory. HTTPS requests use certificate verification. These signals are low-confidence where appropriate and do not prove exploitability. Each finding stores URL, method, check ID, severity, confidence, evidence, reproduction guidance, remediation and authorization context. Findings start as `Suspected`. `Confirmed`, `Fixed` and `Retested` transitions require meaningful operator verification notes. Duplicate findings are fingerprinted and linked to an R6 finding record/evidence entry.

## API endpoints

- `GET /api/r7/adapters`
- `GET /api/r7/coverage`
- `POST /api/r7/projects/{id}/proxy/request`
- `POST /api/r7/projects/{id}/proxy/capture`
- `GET /api/r7/projects/{id}/proxy/history`
- `POST /api/r7/projects/{id}/proxy/replay/{history_id}`
- `POST /api/r7/projects/{id}/crawl`
- `GET /api/r7/projects/{id}/routes`
- `POST /api/r7/projects/{id}/api-documents/import`
- `GET /api/r7/projects/{id}/api-documents`
- `POST/GET /api/r7/projects/{id}/identities`
- `POST/GET /api/r7/projects/{id}/access-comparisons`
- `POST /api/r7/projects/{id}/tests/passive`
- `GET /api/r7/projects/{id}/findings`
- `POST /api/r7/findings/{id}/status`
- `GET /api/r7/projects/{id}/runs`

## Local fixture and tests

`tests/fixtures/r7/intentionally_vulnerable_app.py` is a loopback-only intentionally weak fixture for crawler and passive evidence testing. It is not automatically launched. Run it only in an isolated lab:

```bash
uvicorn tests.fixtures.r7.intentionally_vulnerable_app:app --host 127.0.0.1 --port 8899
```

R7 integration tests start an ephemeral local HTTP server, create an exact loopback-scoped authorization/project/asset, and verify capture, redaction, crawl, form inventory, passive findings, API import, role comparisons, and out-of-scope/mutating-method rejection.

## Remaining gates

- Full browser transparent proxy lifecycle, CA management and UI integration are optional/external via mitmproxy; test on a dedicated browser profile.
- No active injection payload suite or automated authenticated session orchestration.
- No automated file-upload, SSRF callback, path traversal, SQLi, XSS, CSRF, JWT, rate-limit or WebSocket protocol test runner.
- OpenAPI/Postman imports and manually supplied GraphQL/SOAP/WebSocket inventories are not live API protocol validators.
- Full frontend typecheck/production build and Kali 2026.3 validation must be performed in a dependency-enabled Kali environment.
