# SENTINEL AI R6 DEV1

R6 introduces vulnerability intelligence on top of the R5 project/asset model.

### Main additions
- Contextual risk scoring and CVE/CWE/CPE/CVSS/EPSS/KEV storage.
- On-demand NVD, FIRST EPSS and CISA KEV enrichment with cache and rate limiting.
- Project-scoped findings, evidence hashes, deduplication, status history and remediation guidance.
- Finding dashboard, risk trends, false-positive management and asset-relationship candidate chains.
- Safe operator-triggered scanner adapters and conservative Nuclei templates.
- Separate reviewer-key-gated local scan path approvals.

### Known gaps
- Greenbone starts a pre-created task mapped to an exact hostname but does not yet poll the report or import full results.
- ZAP/Greenbone vendor result parsing is incomplete; ZAP baseline warning lines are normalized.
- Lynis host-wide execution is disabled.
- OSV.dev live API enrichment, bulk intelligence synchronization and scheduled updates are not implemented.
- Scanner binaries were not available for live validation in the build environment.
- Frontend production build/typecheck was not run because React/Lucide dependencies are not installed; TSX syntax transpilation passed.
- No physical Kali host was available.

R6 DEV1 is a development checkpoint, not a production-certified security release.
