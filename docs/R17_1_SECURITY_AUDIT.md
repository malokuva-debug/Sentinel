# SENTINEL R17.1 — Universal Security Audit

**Checkpoint:** R17.1 DEV2 (remediation in progress)  
**Baseline:** R17 RC1 → R17.1 DEV1 → DEV2  
**Audit date:** 2026-11-27  
**Classification:** Development security remediation; not a production certification.

## Executive result

The original R17.1 DEV1 global bearer-session gate was not sufficient by itself. The review found legacy object-ID routes that could bypass project membership, global inventory/list routes that exposed cross-project data, WebSocket subscriptions without reliable owner binding, weak login throttling, browser bearer-token storage, and an SSRF DNS-resolution/connect race.

DEV2 closes the identified broad authentication and project-object bypass paths with central middleware and fail-closed legacy restrictions. The R7 HTTP transport now connects to the DNS address validated for the request while preserving the original Host header and TLS SNI. The source release also excludes the runtime database.

**This is not a declaration that every asset-level scope check in every legacy handler has been independently proven.** The endpoint matrix records the central policy applied to each route. Route-specific asset/target semantics still need a final manual review and live browser validation before production certification.

## Endpoint inventory

- 255 API method operations across 229 unique paths were enumerated from the FastAPI application.
- 244 operations require an R15 user session at the global HTTP middleware boundary.
- 11 operations use narrow independent authentication or are deliberately public:
  - `/api/health` and `/api/system/capabilities` — public health/capability data.
  - `/api/r15/auth/bootstrap` — one-time bootstrap guarded by the configured reviewer key.
  - `/api/r15/auth/login` — login endpoint with persistent rate limiting.
  - R15 client report/export endpoints — expiring/revocable client-grant token.
  - R16 inbound webhook endpoint — per-webhook HMAC, timestamp/replay validation, event allowlist, deduplication and a fresh project authorization check.
  - R16 worker heartbeat/claim/complete endpoints — registered worker token and lease validation.
- `OPTIONS` preflight is handled by CORS and does not invoke business operations.

The route-by-route operation matrix is `R17_1_ENDPOINT_POLICY_MATRIX.csv`.

## Findings and remediation status

| Finding | Initial risk | DEV2 disposition |
|---|---|---|
| Legacy R3–R14 API routes lacked a uniform session boundary | Critical | Global R15 session middleware on all `/api/*` operations except documented independent-auth routes |
| Session revocation/expiry not uniformly checked | High | Session hash, active account and expiry checked on each HTTP request and during WebSocket activity |
| Login had no persistent throttling | High | SQLite-backed per-IP+username 5/5min and per-IP 20/5min limits; migration 18 |
| Browser token stored in `sessionStorage` | High | Main workspace, R4 console, R15 reporting and R16 automation use HttpOnly cookie session; bearer compatibility remains for non-browser clients |
| Cookie-authenticated unsafe requests lacked CSRF boundary | High | SameSite=Strict, HttpOnly session cookie, readable double-submit CSRF cookie/header and exact allowed Origin validation |
| Project membership/role enforcement inconsistent | Critical | Central project-path policy plus resource-ID-to-project resolution for R6/R7 findings, R15 findings/reports/evidence/risk requests/client grants and R16 workflows/runs/approvals/schedules/webhooks |
| Cross-project global lists exposed records | High | R5 project, R4 asset and R4 evidence lists membership-filtered; legacy targets/scans and unbound job listing admin-only |
| Legacy WebSocket access did not prove ownership | High | Job stream requires project binding and membership for non-admins; unbound legacy jobs and all legacy scan streams admin-only; session/project policy rechecked during stream |
| SSRF DNS TOCTOU/rebinding | Critical | One-time DNS resolution, unsafe address rejection and pinned httpcore network backend; original hostname retained for TLS SNI/Host; redirects are not followed automatically |
| Oversized/malformed requests and upload path handling | High | 72 MiB request cap with 2 concurrent body buffers; evidence size/MIME/name checks; path basename sanitization; archive analysis does not extract untrusted archives |
| Secrets could enter audit/AI text | High | Central audit-detail redaction; R14 redaction for bearer/JWT/provider tokens/PEM keys; runtime DB removed from source archive |

## Authentication policy

- Session tokens are generated randomly and stored only as hashes in `r15_sessions`.
- Session expiry and active-account state are revalidated for each request.
- Logout deletes the current token hash; the next request fails immediately.
- Successful login always creates a fresh token, preventing reuse of a caller-supplied session identifier.
- Session cookie: `HttpOnly`, `SameSite=Strict`, `Path=/`; `Secure` is set when the API request scheme is HTTPS. The loopback development server uses HTTP and therefore cannot set `Secure` in local mode.
- Cookie-authenticated unsafe methods require an allowed frontend `Origin` and matching `sentinel_csrf` cookie / `X-Sentinel-CSRF` header.
- The browser UI is configured for `127.0.0.1`; use `http://127.0.0.1:5173` so its cookie site matches the API host. `localhost` is retained in CORS compatibility but cross-host cookie behavior is not certified.
- Login rate limits are stored in SQLite and shared across API workers using the same database. They are not a distributed rate limiter across separate database instances.

## Authorization policy

- Project path routes validate active project membership, account-level and project-level role ceilings, approved authorization-document status, and `valid_until` on each request. Administrators can read historical project records, but project writes are still blocked when the authorization is expired or revoked.
- R6–R11 asset-consuming helpers share `r17_in_scope_asset`: the asset must be linked to the project with an allowed relationship, marked authorized, and canonicalized against the exact project scope. Derived service assets must resolve to an authorized in-scope parent. R9 additionally permits a separately reviewer-authorized device relationship, followed by its exact device permission check.
- R6/R7 finding object-ID routes also resolve through an in-scope authorized asset link before access is granted.
- Global account reviewers cannot gain operator/owner privileges through project membership. Operator identities cannot execute reviewer-only approval/review/revocation/decision/retest/verification paths unless explicitly assigned reviewer membership for that project.
- Viewer membership is read-only.
- Project-owned object routes resolve the object to its project before the route handler executes; this closes the R6/R7 finding status route bypass and the mapped R15/R16 object route bypasses.
- Legacy targets and scans are administrator-only because their older data model does not reliably associate each record with a project member. This is intentionally restrictive, not a weakening of authorization.
- R4 job listings are administrator-only; a specific job can be accessed by a non-admin only if its stored payload has a project binding and the caller has current project access. Unbound legacy jobs fail closed.
- Client identities cannot access internal APIs; the client portal uses its own restricted grant.
- Database backup/restore, audit integrity, R4 tool installation and repository refresh, R16 plugin/worker administration and user management are administrator-only. Authorization-document listing and wireless authorization inventory are reviewer/admin only.

## WebSocket policy

- Both R4 job and legacy scan streams require a valid session. Browser cookie connections also require an allowed Origin.
- Job streams require a project ID in the job payload for non-admin users; membership, role and authorization expiry are checked before subscription and again on each event/heartbeat.
- Session expiry, logout, account deactivation or role change closes the stream at the next event/heartbeat check.
- Legacy scan streams are administrator-only until their scan/target records gain reliable project ownership metadata.
- Browser WebSocket clients no longer put session tokens in subprotocols or URLs.

## SSRF policy

- Only HTTP and HTTPS URLs accepted by the R7 scoped-asset validator are fetched. Credentials in URLs and unapproved hosts are rejected by the validator.
- IPv4 and IPv6 loopback, link-local, unspecified, multicast and reserved addresses are rejected. Private ranges are rejected unless the private-target setting is explicitly enabled and the asset is within the approved project scope. Link-local and known metadata addresses (including 169.254.169.254, 168.63.129.16, 192.0.0.192 and fd00:ec2::254) remain blocked; IPv4-mapped IPv6 targets are rejected.
- DNS is resolved once. Every returned address is classified; the selected validated address is pinned in the connection backend. The HTTP Host header and TLS SNI continue to use the original hostname.
- Automatic redirects are disabled. A redirect is recorded but not followed; an operator must submit the next URL through the same scope/DNS validation path.
- Non-HTTP schemes such as `file:`, `ftp:` and local file paths are rejected.
- The pinned backend relies on HTTPX 0.28.1/httpcore 1.x transport internals; the dependency is pinned at the HTTPX layer and a local integration test verifies IP pinning while preserving Host. An upstream HTTPX/httpcore upgrade must rerun this test.

## Input, upload and secret handling

- ASGI request body cap: 72 MiB; at most two request bodies are buffered concurrently.
- Evidence uploads: 12 MiB maximum, MIME metadata syntax checked, filenames stripped to safe basenames, random storage names and project-scoped storage paths.
- Authorization PDF uploads retain their existing 10 MiB limit and PDF header validation.
- Firmware/archive analysis is metadata-only and does not extract untrusted archive members. Traversal members are flagged.
- SQL injection checks use parameterized values; dynamic SQL update identifiers are selected from fixed validated field allowlists.
- Process execution continues to use argument arrays, fixed adapters, timeout/output bounds and no shell interpolation.
- A global log-record filter redacts bearer credentials, token/password/API-key fields and PEM private-key blocks before standard log handlers receive them. Audit details are separately redacted before entering the hash chain. Authentication failures, middleware denials, handler-level 401/403 responses, target-scope denials and WebSocket denials are audited without recording raw tokens.
- R14 AI context redaction masks bearer strings, JWT-like values, provider tokens and PEM private keys.
- The runtime SQLite database and authorization-document directory are not included in the source archive. Runtime secrets must remain in private configuration with restrictive file permissions.

## Residual risks / not certified

1. Exact target/asset scope semantics still need a final endpoint-by-endpoint review of all handler-specific adapters, particularly legacy R3–R5 records and R12–R16 project evidence/workflow references. R6–R11 network/identity/validation asset adapters now share the central exact-scope helper. The central project boundary is not a substitute for checking every asset ID against the approved project asset set.
2. The current application is loopback-only. Remote browser, reverse-proxy and multi-host deployments are not certified. Configure HTTPS before exposing it beyond loopback.
3. No MFA, SSO, password-reset workflow, account recovery or session idle timeout is included.
4. SQLite-backed rate limiting does not coordinate across separate hosts/DB replicas.
5. Audit hash chaining is tamper-evident but not immutable against a host administrator with database/filesystem control.
6. Real-browser cookie/CSRF/WebSocket tests were not available in this environment.
7. Frontend full TypeScript/Vite build is blocked by missing React/Lucide packages; syntax transpilation alone is not a complete build.
8. Kali 2026.3, ARM64, wireless hardware, live external integrations and production deployment were not tested.

## Audit conclusion

The broad R17.1 authentication and project-object authorization gaps have been materially reduced and regression-tested. R17.1 remains **DEV2 / partial remediation** until residual asset-scope review, frontend dependency-backed build, browser end-to-end testing and independent security review are complete.
