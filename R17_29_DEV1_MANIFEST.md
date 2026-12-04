# SENTINEL AI R17.29 DEV1 — Source Manifest

- Version: `17.29.0-dev1`
- Baseline: cumulative R17.28 DEV1 source
- Database schema: 23 (no migration)
- Release class: controlled backend/API evaluation checkpoint; not production-certified

## Changed
- `backend/app/lab_http_transport_r1728.py` — optional deployment-managed CA bundle with verified TLS context; startup validation.
- `tests/test_lab_http_transport_r1728.py` — disposable HTTPS CA/IP-SAN acceptance and registered runtime callback integration test.
- `docs/R17_27_AUTHENTICATED_ISOLATED_LAB.md` — R17.29 deployment contract and test scope.
- `BUILD_STATUS.md`, `frontend/package.json`.

## Boundaries
- Numeric loopback destinations only; fixed GET canary endpoints; synthetic principals only.
- No arbitrary payloads, public targets, production systems, customer data, credential persistence or TLS verification bypass.
- Token issuer and CA trust bundle are deployment-owned; no secrets or test private keys are bundled.
