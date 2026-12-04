# SENTINEL AI R17.8 DEV1 Release Manifest

- Version: `17.8.0-dev1`
- Baseline: `SENTINEL_AI_R17_7_DEV1.zip`
- Database schema: 22
- Primary platform: Linux, loopback-bound SENTINEL API; optional separately exposed mTLS worker gateway
- Release class: backend-tested development checkpoint; not production-certified
- Main documentation: `docs/R17_8_AUTOMATION_EXTENSIBILITY.md`, `R17_8_TEST_REPORT.md`, `BUILD_STATUS.md`

## New source and runtime components

- `backend/app/automation_r178.py` — plugin contract/signature/schema helpers, webhook delivery validation/signing and worker proxy assertion.
- `backend/app/worker_agent_r178.py` — bounded safe HTTP/TCP reference worker.
- `backend/app/worker_gateway_r178.py` — mTLS-only gateway forwarding a narrow worker API allowlist to the loopback API.
- `tools/sentinel-worker-r178.py` and `tools/sentinel-worker-gateway-r178.py` — reference launchers.
- R16 workflow adapter now executes inside R17.2 job lifecycle; durable queue/retry/recovery enhancements and schema 22.

## Verification

- 411/411 backend tests passed across 33 modules in five batches.
- Python compilation passed.
- Fresh schema 22 initialization and SQLite integrity passed.
- OpenAPI route checks passed.
- 18 TS/TSX files syntax-transpiled without diagnostics.
- Full Vite build remains blocked by absent React/React DOM/Lucide dependencies.
- `bwrap` unavailable; actual plugin sandbox execution not tested.
- No live mTLS gateway/worker deployment or external webhook/CI endpoint tested.

Do not interpret these checks as production certification. See the R17.8 test report for exact boundaries and next verification actions.
