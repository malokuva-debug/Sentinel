# SENTINEL R17.12 — AI Offensive-Security Layer

## Scope

R17.12 adds a dedicated AI offensive-security catalogue and specialist-agent architecture to SENTINEL. It is intentionally a policy-controlled analysis layer, not an unrestricted autonomous exploitation engine.

## External projects evaluated

The API catalog currently includes Shannon, BugTraceAI, PentAGI, HexStrike AI, legacy Strix, NVIDIA garak, Microsoft PyRIT, Promptfoo and Inspect AI. Each record carries its upstream source, focus areas, risk rating, integration state, safe integration proposal and reason for restrictions.

Important distinctions:

- Shannon and PentAGI describe autonomous testing/exploitation capabilities. Their direct execution is blocked in SENTINEL pending a separately reviewed disposable worker and policy integration.
- BugTraceAI and HexStrike AI are broad agent/tool suites. No MCP connection or third-party tool invocation is enabled.
- The legacy Strix repository is archived; it is marked rejected rather than presented as a current install candidate.
- garak, PyRIT, Promptfoo and Inspect AI are model-evaluation/red-team frameworks. They remain discovery/review candidates; no external model endpoint is probed.

## Internal specialist agents

Ten internal agent roles are catalogued: Scope Guard, Recon Analyst, Web/API Analyst, Code Security Researcher, Cloud Posture Analyst, AI Model Assessor, Attack-Path Analyst, Finding Validator, Remediation Advisor and Report Synthesizer.

These are capability definitions, not claims that ten autonomous model processes are running. They establish typed roles and execution boundaries for subsequent implementation.

## API

`GET /api/r17.12/ai-offensive/catalog`

Returns external project candidates, internal specialist roles, capability groups and the enforcement policy. The route is metadata-only and does not install or invoke tools.

## Safety and integration gates

- External agent execution is disabled.
- Autonomous exploitation, credential attacks, persistence/lateral movement and data extraction remain disabled.
- Target operations require the existing project authorization and exact scope checks.
- High-risk operations require independent reviewer approval.
- Model endpoints default to loopback-only.
- Any future third-party runtime must use a disposable isolated worker; no host Docker socket or arbitrary shell delegation.
- Agent output is treated as untrusted data and cannot modify authorization policy or system instructions.

## Verification status

The catalogue module, API route and unit/API tests are implemented. This is not a runtime integration of the third-party projects. No external AI agent was installed, started or allowed to contact a target or model endpoint.
