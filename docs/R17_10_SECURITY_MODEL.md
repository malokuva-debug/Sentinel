# SENTINEL Security Model — R17.10 Audit

## Trust boundaries

1. Browser/client to FastAPI: authenticated session, CSRF protections for cookie-authenticated state changes, Origin checks for WebSockets, body-size controls.
2. User to project: role and explicit project membership checks; legacy global endpoints remain restricted where ownership metadata is not reliable.
3. Assessment to target: approved authorization document, validity/status, exact project scope and asset membership are revalidated at execution boundaries.
4. API to local tools: registered adapters and bounded argument-array process execution; shell interpolation is avoided in the process runner.
5. API to plugin: signed package/trust/grant validation; bwrap-only sandbox, no network, read-only package/input, restricted writable tmpfs and resource limits. If sandbox is missing, execution must fail closed.
6. API to remote worker: separate mTLS gateway, certificate fingerprint binding, HMAC proxy assertion, short-lived token, assignment/capability and lease checks. Worker output is untrusted evidence.
7. API to outbound network: URL/DNS validation, pinned destination, no redirects, HTTPS-only webhook delivery and signed payloads.
8. Application to host privilege: non-root service account; optional separate allowlisted privileged broker; no routine operator membership in broker group.

## Security invariants

- No job execution without current authorization, scope, project membership and independent approval where required.
- Submitting operator cannot approve their own job.
- Expired or revoked authorization/worker/plugin grant must stop new execution and invalidate relevant work.
- Untrusted plugin, worker, upload and AI output is never treated as trusted authorization or verified finding by itself.
- Logs, audit details and AI context redact known credential patterns.
- Default API bind is loopback; remote browser mode requires explicit opt-in and exact host allowlisting behind a same-host TLS reverse proxy.
- Uninstall preserves persistent assessment data by default; destructive purge requires explicit confirmation and a backup.

## Residual risks

- No independent penetration test or formal threat-model review.
- No full frontend build/browser acceptance; frontend trust-boundary and UX behaviour are not release-certified.
- No live bwrap runtime, mTLS worker deployment, Nginx TLS deployment or external webhook receiver.
- No target OS installation test beyond Debian 13 amd64 preflight.
- Secret scanner coverage is limited to high-confidence text patterns.
