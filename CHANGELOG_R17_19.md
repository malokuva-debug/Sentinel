# R17.19 DEV1 — 2026-12-02

- Added `vulnerability_validation_r1719.py`, a deterministic evidence-reproducibility engine for exact registered assets.
- Added `r17.19.evidence_validation` to the unified execution adapter registry and invoked it as the final per-asset step in the autonomous infrastructure coordinator.
- Correlates fresh R17.16 read-only web/API observations with exact-asset R7 web findings, R10 identity findings, R8 infrastructure observations/services and R6 general findings.
- Produces `signal_reproduced`, `not_reproduced_in_this_run` or `specialist_validation_required` assessments. Each assessment includes a SHA-256 digest.
- Records open services as exposure observations, not vulnerabilities.
- Does not update R6/R7/R10 finding lifecycle states, mark a vulnerability Confirmed, or claim exploitability/impact.
- Revised the autonomous assessment profile to `r17.autonomous_infrastructure_assessment:v3`; prior v2 acceptance digests are invalid and require a fresh preview and exact acceptance.
- Added `/api/r17.19/catalog`, `/preview`, `/run` and `/report` aliases while retaining R17.17/R17.18 compatibility paths.
- No schema migration; schema remains 23.
- No credentials, payloads, authentication attempts, state changes, persistence, stealth or data extraction.
