# R17.27 DEV1

- Added an authenticated, two-synthetic-principal HTTP canary matrix for exact registered loopback isolated labs.
- Added deployment-injected authentication and HTTP transport callbacks; the adapter fails closed and sends zero requests when callbacks are not configured.
- Integrated the adapter into the R17.23 per-asset assessment coordinator for explicitly configured isolated-lab assets.
- Advanced autonomous assessment acceptance profile to v10 so previous acceptances require a fresh preview and explicit acceptance.
- Added focused tests and deployment documentation.
- No database migration. No SQLi/SSRF exploit validator, arbitrary payload execution, production target testing, or live provider test was added.


# R17.28 DEV1 — Concrete isolated-lab transport

- Added `backend/app/lab_http_transport_r1728.py`, a concrete HTTPX transport enforcing numeric loopback destinations, GET-only requests, no redirects, no ambient proxies, no cookie persistence, no retries, TLS certificate verification, 5-second timeout and a 16 KiB streaming response cap.
- Added `configure_httpx_lab_runtime()` to connect a deployment-owned synthetic-principal token issuer to the concrete transport. The identity issuer remains externally supplied; no credentials are embedded or persisted.
- Added real loopback HTTP acceptance tests covering own-canary allow, cross-canary deny, redirect refusal, public-origin refusal, policy downgrade refusal and oversized response rejection.
- Focused tests: 12 passed, 0 failed. These are local synthetic tests, not production or public-target tests.
- No database migration and no acceptance-profile change; the R17.27 scope/approval digest remains valid because the same fixed four-request capability is implemented with a concrete transport.
