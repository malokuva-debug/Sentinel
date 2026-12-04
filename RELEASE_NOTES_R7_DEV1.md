# SENTINEL AI R7 DEV1

R7 DEV1 introduces a controlled Web & API Security workspace.

- Inspect and replay only GET/HEAD/OPTIONS requests through the built-in request client.
- Optionally capture exact-allowlisted browser traffic through the mitmproxy addon.
- Redact authorization, cookie, token, secret and API-key material before storage.
- Crawl same-origin pages with bounded GET requests; discover links, forms, parameter names, scripts and auth-boundary hints.
- Import OpenAPI/Swagger, Postman, GraphQL, SOAP and WebSocket endpoint metadata.
- Maintain credential-free test identities and operator-recorded role comparison evidence.
- Run passive security checks and correlate Suspected results into R6.
- Preserve existing R3–R6 data through checksum-tracked migration 7.

## Validation

- 98 backend unit/integration/regression tests pass.
- Includes live local HTTP integration for scope, crawler, redaction, passive checks, API import, role comparison and prohibited method rejection.
- Python compilation and TSX syntax transpilation pass.
- Full TypeScript project check/Vite build not verified: React/Lucide dependencies are not installed in the build environment.
- Kali 2026.3 and external mitmproxy/browser CA lifecycle are not verified.

## Important limitations

R7 DEV1 does not run exploit payloads or mutating HTTP methods. SQL injection, XSS execution, SSRF callback testing, path traversal, upload execution, credential guessing, session fixation, automated BOLA/BFLA, rate-limit stress, JWT testing and WebSocket protocol testing remain future gated work. Passive signals are not proof. Refer to `docs/R7_WEB_API_SECURITY.md`.
