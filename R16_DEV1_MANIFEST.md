# SENTINEL AI R16 DEV1 Manifest

- Version: `16.0.0-dev1`
- Database schema: 17 (additive migration from R15 schema 16)
- Base checkpoint: SENTINEL AI R15 DEV1
- New backend: `backend/app/automation_r16.py`, `backend/app/plugin_sdk_r16.py`
- New frontend: `frontend/src/AutomationWorkspaceR16.tsx`; integrated into `App.tsx`
- New API routes: 29 paths / 31 methods under `/api/r16`
- New tables: `r16_workflows`, `r16_runs`, `r16_node_runs`, `r16_approvals`, `r16_schedules`, `r16_events`, `r16_plugins`, `r16_webhooks`, `r16_workers`, `r16_worker_projects`, `r16_worker_jobs`, `r16_webhook_deliveries`
- New tests: `tests/test_automation_r16.py`, `tests/test_automation_r16_api.py`
- New docs: `docs/R16_AUTOMATION_EXTENSIBILITY.md`
- Plugin SDK example: `examples/plugins/inventory_manifest.json`; signer: `tools/sign_r16_plugin_manifest.py`
- Security: project role and current authorization checks before runs and nodes; loopback-only API; no arbitrary plugin execution or shell commands; worker dispatch restricted to read-only inventory/evidence workflows; signed inbound webhooks with replay window; scheduled runs revalidate authorization.
- Limitations: no remote worker transport, mTLS, plugin sandbox/runtime, outbound webhook delivery, production scheduler HA, or full active assessment automation. R16 node handlers summarize existing records and pause for human approval at sensitive checkpoints.
