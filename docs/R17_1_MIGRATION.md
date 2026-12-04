# R17.1 DEV2 migration notes

R17.1 DEV2 adds SQLite schema migration **18** (`r17_login_rate_limit`) for persistent login throttling. The migration is additive and preserves R3–R17 records.

## Upgrade
1. Stop the running SENTINEL service.
2. Create an online database backup and preserve the private runtime `data/` directory outside the source tree.
3. Replace application source with the R17.1 DEV2 source archive. Do not replace or distribute the runtime database, authorization documents, evidence, backups or secrets.
4. Keep `SENTINEL_REVIEWER_KEY` configured. It remains required for initial bootstrap and independent reviewer operations.
5. Start SENTINEL as the dedicated unprivileged service user. Startup applies migration 18 and creates the `r17_login_attempts` table/index.
6. Use the browser UI at `http://127.0.0.1:5173` when the API is at `127.0.0.1:8765`; the browser uses the HttpOnly cookie session and CSRF double-submit header.
7. Verify schema version 18, `/api/r15/auth/me`, session expiry/logout, a project member's project access and denial for a non-member.
8. Confirm `SENTINEL_TESTING` is unset in deployment.

## Rollback
Stop the service, restore the prior source archive and matching database backup together. Do not restore an older source against a schema 18 database unless you restore the matching pre-upgrade backup as well.

## Compatibility
- Existing R15 accounts and password hashes are preserved.
- Browser workspaces now use cookie sessions. The API continues to return a bearer token for non-browser client compatibility.
- Legacy `/api/targets` and `/api/scans` endpoints are administrator-only until their ownership metadata is migrated to projects.
- Legacy R4 jobs without a project binding and legacy scan WebSockets are administrator-only.
- `SENTINEL_ALLOW_PRIVATE_TARGETS=1` is an explicit private-target setting; a target must still be within the approved project scope. Link-local/metadata addresses remain blocked.
- `SENTINEL_TESTING=1` is test-only. It must never be set in a deployment.
