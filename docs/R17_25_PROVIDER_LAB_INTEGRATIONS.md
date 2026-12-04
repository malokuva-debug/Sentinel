# R17.25 DEV1 — Provider Snapshot Evaluation and Lab Isolation

## Implemented

- Azure RBAC snapshot evaluator: exact tenant/subscription/principal binding, subscription and supplied ancestor-scope inheritance, management and data actions, `notActions`/`notDataActions`, explicit deny precedence, deny exclusions, conditional assignments and PIM eligibility marked indeterminate.
- GCP IAM hierarchy snapshot evaluator: supplied organization/folder/project policy chain, supplied group-membership expansion, custom-role permission maps, deny policy precedence/exceptions, and conditional/missing evidence marked indeterminate.
- Unified execution adapters for registered Azure/GCP snapshots and two-principal synthetic canary authorization matrices. They read only the exact registered asset's structured attributes and make no provider or application authentication calls.
- PostgreSQL secret-manager-reference connector primitive: supports opaque vault references resolved by an injected provider adapter, exact configured host/database checks, TLS enforcement, fixed metadata-only SQL, and ephemeral credential cleanup. No secret value is returned or persisted.
- MySQL metadata connector primitive: fixed metadata queries, read-only transaction, TLS-cipher requirement, exact expected server hostname/database, and no row data export.
- OCI registry manifest retrieval primitive: exact registry allowlist, exact repository and immutable SHA-256 digest, HTTPS only, redirects blocked, bounded manifest bytes, optional short-lived bearer token callback, no layer downloads and no image execution.
- Two-principal/two-canary matrix: verifies Alice/Bob own-object allow and cross-object deny observations, exact canary response binding, duplicate/missing/unexpected case detection and evidence hash.
- Autonomous assessment acceptance profile advanced to `r17.autonomous_infrastructure_assessment:v9`; earlier v8 acceptances require a fresh preview and explicit acceptance.

## Security and evidence semantics

- Azure/GCP outputs are **snapshot evaluations**, not provider-native authoritative effective-access decisions. Missing conditions, PIM state, group membership, ancestor policies or custom-role evidence remain indeterminate.
- Database connectors are callable primitives, not an end-user connection setup UI or a production secret-manager integration. They require trusted injected secret-resolver and driver factories. No live DB was contacted during build/tests.
- OCI retrieval is a callable primitive. Registry allowlist, DNS/network egress policy, token acquisition and deployment-specific TLS trust still need live integration validation. No live registry was contacted during build/tests.
- The canary matrix evaluates supplied synthetic lab observations. It does not authenticate to a live app and cannot prove production IDOR behavior.
- No exploit payloads, shell access, credential guessing, persistence, stealth, lateral movement, destructive actions or customer-data extraction were added.

## Verification

See `BUILD_STATUS.md` for exact focused test batches. The R17.25 integration tests use local fakes/fixtures; they do not count as live provider, database, registry or application integration tests.
