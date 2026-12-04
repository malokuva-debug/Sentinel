# R17.1 — Universal Authentication and Authorization Boundary

This document is superseded by the detailed DEV2 security audit, remediation report and endpoint matrix:

- `R17_1_SECURITY_AUDIT.md`
- `R17_1_REMEDIATION_REPORT.md`
- `R17_1_TEST_REPORT.md`
- `R17_1_ENDPOINT_POLICY_MATRIX.csv`

## DEV2 summary

- Every API route is covered by the central R15 session boundary unless it uses a narrowly defined public, client-grant, webhook-HMAC or worker-token authentication mechanism.
- Session expiry, active-account state and logout revocation are checked per request.
- Browser sessions use HttpOnly/SameSite cookies and double-submit CSRF checks; the browser frontend no longer stores the user session token in `sessionStorage`.
- Project path and mapped object-ID routes enforce membership, role ceilings and current approved authorization state/expiry.
- Legacy targets/scans and unbound job data fail closed to administrator-only access until ownership metadata is migrated.
- WebSocket job access is project-bound for non-admins and revalidated during the stream; legacy scan streams are admin-only.
- R7 URL fetches pin the validated DNS address at the connection layer and do not follow redirects automatically.
- SQLite migration 18 adds persistent login throttling; audit and AI context redact credential-like values.

## Important deployment constraints

- Loopback-only deployment remains the supported baseline. Use HTTPS before exposing the service through a remote proxy.
- The browser UI is intended to use `127.0.0.1` to match the API cookie host.
- Do not set `SENTINEL_TESTING=1` in deployment.
- This DEV2 checkpoint is not a production certification. Exact asset-scope route review, browser E2E and external security review remain open.
