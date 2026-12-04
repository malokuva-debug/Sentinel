# SENTINEL AI R15 DEV1 — Release Notes

SENTINEL AI R15 adds a professional reporting and assessment-delivery layer while preserving the R14 security model.

## Delivered

- Executive, technical and combined report snapshots.
- PDF, HTML, DOCX, CSV and JSON export.
- Unified finding aggregation from R6 vulnerability intelligence, R7 web/API, R10 identity and the R15 finding register.
- Evidence vault with 12 MiB per-file limit, SHA-256 verification and evidence-linked reviewer retesting.
- Assignment, comments, lifecycle history, remediation, retest, accepted risk and closure constraints.
- Risk acceptance tied to a distinct named active R15 account with project reviewer/owner privileges, justification, expiry and audit history.
- Project roles and collaboration accounts using salted PBKDF2 password hashes and hashed bearer sessions.
- Client portal with one-time-issued expiring/revocable bearer grants, approved-report-only access and export formats.
- Curated compliance control starter catalog and per-finding mapping across R6/R7/R10/R15 findings.
- Assessment snapshots; fixed is counted only after evidence-backed verified retest. Disappeared findings are classified as not observed.
- Reporting Center and Client Portal workspaces.

## Database

- Additive schema migrations 15 and 16.
- Migration 15 checksum preserved; migration 16 adds approver account identity and external-source compliance mapping.
- R3–R14 tables and data retained.

## Security notes

- API remains loopback-only. Remote client hosting is not enabled; do not remove the loopback guard.
- Initial admin bootstrap requires a configured `SENTINEL_REVIEWER_KEY`; there is no default account/password.
- Client accounts cannot join internal project workspaces. Client access uses a separate read-only grant.
- Evidence is hashed but not encrypted at rest and not immutable against host administrator access.
- Compliance mappings are not certifications or proof of compliance.

## Validation

- 257 backend tests passed.
- Python compilation passed.
- FastAPI OpenAPI generation passed: 200 total paths, 32 R15 paths.
- 15 TS/TSX files syntax-transpiled with zero syntax diagnostics.
- Full frontend semantic typecheck/Vite production build remains unverified because React/lucide dependencies could not be installed in the offline build environment; `npm install` timed out.
- Physical Kali/Windows and remote client deployment were not tested.

This is a DEV1 development checkpoint, not a production-certified release.
