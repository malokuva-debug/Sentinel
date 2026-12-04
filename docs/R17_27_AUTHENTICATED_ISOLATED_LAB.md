# R17.27 — Authenticated Synthetic-Principal Lab Validation

## Scope

R17.27 adds a bounded authenticated HTTP validation primitive for an explicitly registered isolated lab. It executes four fixed `GET` requests: each synthetic principal reads its own canary object and attempts to read the other synthetic principal's canary object.

## Enforced controls

- Asset must be registered with `isolated_lab=true` and `environment=isolated_lab`.
- Origin must exactly match the registered asset identifier and resolve syntactically to `localhost`, `127.0.0.0/8`, or `::1`; no arbitrary hostname, URL path, query, fragment or embedded credentials.
- Principals must be distinct and use the `synthetic:` namespace. Object identifiers must be distinct `canary-` IDs.
- Only fixed `GET /__sentinel/canary/{id}` requests are issued. There are no caller-supplied paths, methods, headers or payloads.
- Authentication and HTTP transport are injected by the trusted deployment. The transport contract explicitly disables redirects, ambient proxy configuration, cookies and retries; requires TLS verification; and caps responses at 16 KiB with a 5-second timeout.
- Tokens are used only for the request and never returned or persisted. Response bodies are not copied into the result; only the exact synthetic canary binding and status decision are retained.
- The autonomous R17.23 coordinator invokes the adapter only when an exact `lab_two_principal_http` configuration is registered on an isolated-lab asset. If trusted runtime callbacks are not configured, it returns `not_configured` and sends zero requests.
- Acceptance profile advanced to `r17.autonomous_infrastructure_assessment:v10`; previous acceptance digests must be previewed and explicitly accepted again.

## Runtime integration requirements

A deployment must call `configure_lab_http_runtime(auth_resolver=..., requester=...)` during trusted startup. The authentication callback must issue short-lived credentials only for the two registered synthetic principals. The HTTP callback must implement the passed constraints and must not follow redirects, use a cookie jar, retry, or use environment proxy settings. These callbacks are not configured in this development archive and no live application was contacted.

## Verification

- Unit tests exercise own-object allow, cross-object deny, cross-object access violation, non-lab rejection, non-loopback rejection, origin binding, duplicate identity rejection and malformed-token rejection.
- Tests use injected fake authentication and HTTP callbacks. No network request is sent by the test suite.

## Not implemented in R17.27

- No exploit payloads or arbitrary SQL statements are generated or sent.
- Disposable-clone SQL injection and SSRF regression validators are not implemented in this milestone.
- No real cloud tenant, database, external registry or production application was contacted.
- No claim of arbitrary compromise, universal exploit coverage, or production certification is made.


## R17.28 concrete transport and deployment wiring

`backend/app/lab_http_transport_r1728.py` now supplies `bounded_loopback_get`, a concrete HTTPX implementation of the R17.27 transport contract. It rejects non-numeric loopback destinations (IPv4/IPv6 literal only), uses a fresh HTTPX client for every request, disables ambient proxy settings and redirects, uses no cookie jar or retries, verifies TLS certificates, enforces a 5-second timeout, and streams at most 16 KiB before parsing JSON. Denial response bodies are discarded.

During trusted application startup, a deployment may call `configure_httpx_lab_runtime(auth_resolver=...)`. The supplied resolver must issue short-lived tokens only for the two registered synthetic identities and enforce the lab's identity lifecycle. It must not issue credentials for real users. The archive intentionally does not include a token issuer, secret, static credential, or production identity-provider configuration.

R17.28 acceptance tests start a disposable local loopback HTTP server and execute the complete four-request synthetic-user matrix through the concrete HTTPX transport. They verify two own-object allows and two cross-object denies, and separately verify redirect refusal, public-origin rejection, policy downgrade rejection and response-size enforcement. This is a real local transport test but **not** a TLS certificate acceptance test, production identity-provider test, or live customer-application test. Production-like TLS acceptance still requires a disposable local HTTPS service with a deployment-managed test CA and a real synthetic-principal issuer.


## R17.29 HTTPS trust and runtime acceptance

R17.29 extends `configure_httpx_lab_runtime(auth_resolver=..., ca_bundle=...)` with an optional deployment-managed CA bundle. The path must be absolute and resolve to a regular, non-symlink file; it is validated at trusted startup. The transport constructs a verified SSL context from that bundle and continues to validate the server certificate chain and IP-address SAN. It never turns verification off. The CA bundle path is deployment configuration, not an assessment payload field, and no private key or test CA is packaged.

The R17.29 HTTPS test creates an ephemeral test CA and a short-lived server certificate with an IP SAN for `127.0.0.1`, starts a disposable local TLS server, and successfully reads only the JSON canary using the configured CA. The integration test also obtains both callbacks from `get_lab_http_runtime()` and passes those callbacks to the same four-case check used by the unified execution adapter. Runtime-unconfigured behavior is asserted to return no callbacks.

This validates local TLS trust wiring and runtime callback registration. It does not validate a real deployment identity provider, production trust-store operations, or any non-loopback target.
