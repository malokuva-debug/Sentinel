# SENTINEL AI R17.27 DEV1 Manifest

- Baseline: `SENTINEL_AI_R17_26_DEV1_SOURCE.zip`
- Release: `17.27.0-dev1`
- SQLite schema: 23 (no migration)
- New module: `backend/app/security_integrations_r1727.py`
- Updated modules: `backend/app/unified_execution.py`, `backend/app/autonomous_assessment_r1717.py`
- Tests: `tests/test_security_integrations_r1727.py`
- Documentation: `docs/R17_27_AUTHENTICATED_ISOLATED_LAB.md`
- Changelog: `CHANGELOG_R17_27.md`
- Assessment profile: `r17.autonomous_infrastructure_assessment:v10`
- Runtime HTTP/auth callbacks are deployment-injected and not configured in this archive.
- Status: development checkpoint; controlled backend/API evaluation only; not production-certified.


## R17.28 DEV1 additive transport update
- Added `backend/app/lab_http_transport_r1728.py` and `tests/test_lab_http_transport_r1728.py`.
- HTTPX transport is bounded to numeric loopback addresses, fixed GET, no redirects/proxy/cookies/retries, certificate verification, 5-second timeout and 16 KiB streamed response cap.
- `configure_httpx_lab_runtime()` wires an externally supplied synthetic-principal token issuer to the concrete requester. No identity provider or credentials are bundled.
- Local loopback acceptance verifies full four-request allow/deny matrix. TLS CA and external identity-provider acceptance remain outstanding.
- Focused R17.27/R17.28 tests: 12 passed, 0 failed.
- Release remains development-only; production NO-GO.
