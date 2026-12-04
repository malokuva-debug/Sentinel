# SENTINEL AI R17.12 DEV1 — Manifest

- Version: `17.12.0-dev1`
- Baseline: R17.11 DEV1 cumulative source
- Database schema: 22 (unchanged)
- Release class: development increment; NO-GO / not production-certified
- Objective: AI offensive-security project catalogue and controlled specialist-agent architecture
- New API: `GET /api/r17.12/ai-offensive/catalog`
- External AI security projects catalogued: 9
- Internal specialist-agent roles: 10 (role definitions only; not active autonomous processes)
- Capability groups: 8
- New third-party runtime integrations: 0
- Autonomous exploit execution: disabled
- New DB migrations: 0

## Verification

- AI catalogue + R4 API + operational registry + tool registry: 39 passed, 0 failed
- R17 security boundary suite: 31 passed, 0 failed
- Python compileall: passed
- No external agent, scanner, target, or model endpoint was executed/contacted
- Frontend production build remains blocked by npm registry DNS failure inherited from R17.11
