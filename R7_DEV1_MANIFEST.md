# SENTINEL AI R7 DEV1 manifest

- Release: 7.0.0-dev1
- Base: inspected SENTINEL_AI_R6_DEV1 source archive
- Database migration: 7 (`r7_web_api_security`)
- New backend: `backend/app/web_security.py`; R7 routes in `backend/app/main.py`
- New frontend: `frontend/src/WebSecurityWorkspace.tsx`; navigation integration in `frontend/src/App.tsx`
- Optional proxy bridge: `tools/r7_mitmproxy_addon.py`
- Local fixture: `tests/fixtures/r7/intentionally_vulnerable_app.py`
- Tests: `tests/test_web_r7.py` and R7 API integration test in `tests/test_r4_api.py`
- Authorization: project authorization revalidation and exact linked asset required for all R7 operations
- Network behavior: same-origin GET-only crawl; request inspector supports GET/HEAD/OPTIONS; automatic redirects disabled
- Evidence: headers, cookies, bearer/API tokens and token-like body fields redacted before persistence
- Correlation: R7 findings create/link R6 finding/evidence records as Suspected
- 98 backend tests pass; frontend TSX syntax transpilation passes

This is a development checkpoint, not a production-certified DAST release. See `docs/R7_WEB_API_SECURITY.md` for exact implemented coverage and open validation gates.
