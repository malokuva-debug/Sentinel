# SENTINEL AI R17.16 DEV2 — Source Manifest

- Version: `17.16.0-dev2`
- Database schema: `23` (unchanged)
- Release status: `NO-GO / NOT CERTIFIED`
- Baseline: cumulative R17.16 DEV1 source

## DEV2 changes
- Bounded read-only HTTP/API discovery: root GET, CORS OPTIONS preflight, and six fixed public metadata/API documentation paths.
- Revalidation of authorization approval and expiry, scope, exclusions, asset inventory, operator acceptance and digest before each request.
- CORS reflection and public resource observations; no automatic claim of confirmed vulnerability.
- Updated acceptance profile digest to v2; old DEV1 acceptance is not reused.

## Verification
- R17.16 tests: 15 passed.
- Combined R17.16/R17.2/R17.12–R17.15 regression: 69 passed.
- R17.4: 10 passed; R17.5: 21 passed; R17 security boundary: 31 passed on isolated rerun.
- Python compile: passed.
- Frontend build: blocked because React and Lucide dependencies are absent from `frontend/node_modules`.
- Network execution tests used a mocked HTTP transport; no third-party target was contacted.

See `BUILD_STATUS.md` and `docs/R17_16_AUTONOMOUS_OPERATIONS.md` for details and limitations.
