# R17.20 DEV1

- Added `backend/app/posture_artifacts_r1720.py` for bounded SBOM CVE-reference review, static IAM wildcard-pattern checks, and explicit database posture boolean checks.
- Integrated artifact analysis into the R17.17/R17.18/R17.19 per-asset autonomous coordinator after revalidating authorization and exact asset scope.
- Upgraded the autonomous assessment acceptance profile from v3 to v4 so prior acceptances cannot silently authorize the expanded assessment plan.
- Added focused tests for limits, narrow/wildcard IAM policies, SBOM reference handling, database secret-value redaction, missing evidence, and artifact-bundle behavior.
- No database schema migration. No live provider/database connections or mutating tests added.
