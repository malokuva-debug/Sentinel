# R17.12 DEV1 — AI Offensive-Security Layer

- Added metadata-only catalog for nine AI security projects/frameworks, including Shannon, BugTraceAI, PentAGI, HexStrike AI, legacy Strix, garak, PyRIT, Promptfoo and Inspect AI.
- Added ten internal specialist-agent role definitions and eight capability groups.
- Added `GET /api/r17.12/ai-offensive/catalog`.
- Explicitly blocked direct third-party agent execution and autonomous exploitation; preserved authorization and reviewer requirements.
- Added unit and API tests for catalogue completeness, capability references, defensive copies and policy defaults.
- No database migration; no third-party package installation; no external target/model interaction.
