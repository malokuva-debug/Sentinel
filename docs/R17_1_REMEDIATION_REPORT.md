# R17.1 DEV2 — Remediation Report

## Code changes

- `backend/app/main.py`
  - Shared `r17_in_scope_asset` enforces project link, relationship, asset authorization state and exact project scope; derived service records must resolve to an authorized parent. R9 reviewer-authorized devices use their own exact permission record.
  - Central HTTP session gate; independent-auth exceptions; CSRF cookie checks; role and project membership policy; object-ID project resolver; admin-only legacy routes; membership-filtered R4/R5 collections; R4 and scan WebSocket checks; pinned DNS transport; request-body cap; evidence upload filename/MIME validation.
  - Cookie-authenticated WebSocket Origin check and stream revalidation.
- `backend/app/recon_r5.py`
  - Expanded canonical asset aliases/types and exact matching for identity/cloud/network assets so project-scope checks apply consistently to R6–R11 target records.
- `backend/app/db.py`
  - Schema migration 18 adds persistent login attempt buckets.
  - Audit detail redaction before append to the existing tamper-evident chain.
- `backend/app/analyst_r14.py`
  - Redaction for bearer tokens, JWT-like values, provider tokens and PEM private keys.
- Frontend `App.tsx`, `ReportingCenterR15.tsx`, `AutomationWorkspaceR16.tsx`, `R4Console.tsx`
  - Browser requests use cookie sessions, credentials inclusion and CSRF headers; browser session tokens are no longer stored in `sessionStorage`; WebSockets use cookies rather than bearer subprotocols.
- `tests/test_r17_security_boundary.py`
  - 31 regression tests for session expiry/fixation/revocation, cookie and CSRF behavior, login throttling, cross-project access, role boundaries, WebSocket denial/revocation, SSRF pinning, injection, request size, path traversal, archive traversal and secret masking.
- `docs/R17_1_ENDPOINT_POLICY_MATRIX.csv`
  - 255 operation-level endpoint inventory.

## Database migration

Migration 18 creates `r17_login_attempts` with an indexed key/time pair. Existing tables and records are preserved. Backup restore validation now requires schema version 18 and the rate-limit table.

## Compatibility notes

- Browser workspaces use the cookie path. The API still returns a bearer token for existing non-browser clients; bearer auth remains supported.
- Cookie-based browser use is intended with frontend and API on the same loopback host (`127.0.0.1`).
- Legacy target/scan APIs and legacy scan WebSockets are administrator-only until ownership is migrated into the project/asset model.
- Legacy R4 jobs without `project_id` in payload are administrator-only.
- `SENTINEL_TESTING=1` only bypasses middleware for the literal TestClient peer name; it must remain unset in deployment. The startup root guard also treats this as a test-only setting.

## Status

Implemented and tested as a development checkpoint. Not production-certified; see `R17_1_SECURITY_AUDIT.md` for residual risks.
