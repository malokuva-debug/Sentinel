# R7 — Web Application & API Security

## DEV1
- Added migration 7 for scoped HTTP history, site maps/routes, imported API documents, test identities, role comparisons, findings and test runs.
- Added controlled GET/HEAD/OPTIONS HTTP request inspection and safe-method replay.
- Added optional exact-host mitmproxy capture addon and redaction-aware capture API.
- Added same-origin bounded GET-only crawler with forms, parameter names, JavaScript references and authentication-boundary hints.
- Added OpenAPI/Swagger, Postman, GraphQL, SOAP and WebSocket endpoint inventory imports.
- Added credential-free test identity records and operator-recorded role comparisons.
- Added passive security checks and low-confidence indicators; no exploit payloads or mutating requests are sent.
- Correlated R7 findings/evidence into R6 vulnerability records as Suspected.
- Added local HTTP fixture and end-to-end scope/redaction tests.
- Preserved R3–R6 migrations and regression suite.

See `docs/R7_WEB_API_SECURITY.md` for limitations and release gates.
