# R17.24 DEV1

- Added exact-scope AWS IAM `SimulatePrincipalPolicy` endpoint with separate reviewer permission, STS identity binding, explicit action/resource constraints and hashed activity evidence.
- Added conservative Azure role and GCP IAM snapshot permission evaluators; conditional and incomplete evidence remains indeterminate.
- Added injected PostgreSQL metadata-only TLS/read-only connector routine with fixed SQL and exact database binding.
- Added immutable OCI manifest digest verification and detached Ed25519 attestation verification.
- Added loopback-only isolated-lab GET validator for basic security headers and CORS observations.
- Integrated optional isolated-lab validation and idempotent R15 report-draft persistence into the R17.23 per-asset assessment adapter.
- Advanced autonomous assessment acceptance profile to v8; v7 acceptances require fresh preview and explicit acceptance.
- No schema migration; schema remains 23.
