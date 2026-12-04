# SENTINEL AI R17.15 DEV1 Manifest

- Version: `17.15.0-dev1`
- Cumulative baseline: SENTINEL AI R17.14 DEV1
- Database schema: 23 (no migration)
- Release status: NO-GO / NOT CERTIFIED

## Added
- `backend/app/ai_agent_runtime_r1715.py`
- `tests/test_ai_agent_runtime_r1715.py`
- `docs/R17_15_LOCAL_AI_AND_WORKERS.md`
- `CHANGELOG_R17_15.md`
- `config/agent-ollama.env.example`

## Modified
- `backend/app/main.py`
- `tests/test_ai_orchestration_r1714.py`
- `BUILD_STATUS.md`

## New API
- `GET /api/r17.15/agents/runtime`
- `POST /api/r17.15/agents/provider/check`

## Security properties
- Optional Ollama provider is loopback-only and requires exact model name plus SHA-256 digest pin.
- Model receives bounded, redacted metadata only; no tools, command execution or target access.
- Specialist deterministic work runs in one-shot subprocesses with resource limits where supported.
- Network namespace isolation is not implemented; this is not represented as a hardened sandbox.
- Existing R17.14 independent review, project authorization, per-task policy checks, append-only event chain and memory remain in force.

## Verification
See `BUILD_STATUS.md` and `docs/R17_15_LOCAL_AI_AND_WORKERS.md` for exact test batches, timing-sensitive regressions and limitations. Live Ollama and Windows-host acceptance were not available in this environment.
