# R17.17 DEV1 — 2026-12-01

- Added a deterministic multi-infrastructure assessment planner bound to exact registered assets, project scope, exclusions, authorization-document SHA-256 and asset-attribute hashes.
- Added an autonomous per-asset coordinator that reuses the existing typed R5/R6/R7/R8/R9/R17.16 adapters, selects modules by asset type, and revalidates authorization and acceptance before each step.
- Added preview, explicit acceptance, job submission and hash-stamped report APIs under `/api/r17.17`.
- Added the Autonomous Infrastructure dashboard workspace.
- Reused R17.2 independent reviewer approvals and immutable audit events; no database migration.
- Added six tests for planning, digest binding, asset caps, route registration, adapter orchestration and fail-closed acceptance.
- No exploit payloads, credential attempts, mutations, persistence, stealth or data extraction were added.
