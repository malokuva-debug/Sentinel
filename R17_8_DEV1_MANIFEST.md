# SENTINEL AI R17.8 DEV1 Manifest

- Baseline: `SENTINEL_AI_R17_7_DEV1.zip`
- Release: R17.8 DEV1 — Automation and Extensibility Completion
- API version: `17.8.0-dev1`
- SQLite schema: 22 (additive migration from schema 21)
- New modules: `backend/app/automation_r178.py`, `backend/app/worker_agent_r178.py`, `backend/app/worker_gateway_r178.py`
- Updated modules: R16 workflow validator, R17.2 unified execution engine, DB migration and API, R16 automation UI, R17.2 execution UI, backend requirements
- New CLI entry points: `tools/sentinel-worker-r178.py`, `tools/sentinel-worker-gateway-r178.py`
- Existing R3–R17.7 functionality and authorization boundaries preserved.
- Regression: 411/411 backend tests passed across 33 modules in five batches.
- Python compilation, OpenAPI, fresh schema 22 integrity and TS/TSX syntax transpilation passed.
- Release status: DEV1 development checkpoint; not production-certified.
