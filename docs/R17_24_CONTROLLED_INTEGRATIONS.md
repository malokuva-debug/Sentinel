# R17.24 DEV1 — Controlled integrations and isolated-lab validation

## Implemented

- AWS IAM effective-permission simulation endpoint: `POST /api/r10/projects/{project_id}/effective-permissions/aws/simulate`. Requires a separately reviewer-approved `effective_permission_simulation` permission for the exact AWS identity asset, current caller identity matching the registered 12-digit account, exact principal ARN, one concrete resource ARN, explicit non-wildcard actions, named operator, and exact confirmation phrase. Calls only `sts get-caller-identity` and `iam simulate-principal-policy`; it does not change AWS state. Simulation output is bound to the exact requested action/resource pairs and hashed in R10 activity.
- Azure and GCP policy-snapshot evaluators conservatively classify candidate permissions and leave conditional/missing definitions indeterminate. They are not full provider-native effective-access engines.
- PostgreSQL metadata collector accepts an injected connection factory/secret reference from the host application, verifies exact database identity and TLS, then executes only fixed `SELECT` metadata statements inside a read-only transaction. It never accepts raw SQL, stores credentials, reads application rows, or performs writes. A production secret-manager adapter and live driver wiring remain outstanding.
- OCI manifest verifier requires an exact registry/repository plus immutable `sha256` digest, verifies the manifest bytes against that digest, and verifies detached Ed25519 attestations against an explicit trust anchor. It does not fetch registry content or execute/pull image layers; registry auth/transport adapter remains outstanding.
- Loopback-only active web validator is registered as `r17.24.loopback_web_validator`. It requires the asset to be marked `isolated_lab`, the exact registered URL and matching loopback asset identifier, uses GET only, sends no cookies/authorization/payloads, blocks redirects, limits response bytes, and checks basic headers/CORS reflection.
- R17.23 assessment now persists a report draft through the R15 reporting store. Drafts remain unpublished and require the existing independent reviewer approval. The autonomous acceptance profile advances to v8; prior v7 acceptances require a fresh preview and explicit acceptance.

## Security boundaries

- No arbitrary target URL, non-loopback lab probe, shell payload, credential guessing, persistence, stealth, lateral movement, destructive test or data extraction is added.
- AWS simulation is not proof of a successful runtime request. SCPs, permission boundaries, resource policies, session policies, conditions and service-specific enforcement can change effective access.
- Azure evaluator does not implement the complete Azure authorization engine, deny assignments, PIM activation, inherited scopes or all condition semantics.
- GCP evaluator does not resolve full organization/folder inheritance, deny policies, conditions, custom role completeness or service-specific enforcement.
- PostgreSQL code is a tested connector routine with an injected driver, not yet a production live connector wired to SENTINEL's secret manager. No live database was contacted.
- OCI verifier checks supplied manifest/attestation bytes; no registry retrieval/authentication was performed.
- Loopback checks only establish observations from a local lab endpoint; they do not establish authenticated IDOR, SQL injection, SSRF, code execution or arbitrary host compromise.

## Verification

R17.24 focused tests cover AWS decision binding, Azure/GCP conditional uncertainty, PostgreSQL TLS/read-only/exact-database requirements, OCI digest immutability, and loopback-only GET validation. Existing R10, R17.21–R17.23 and unified execution suites are run separately and results are recorded in `BUILD_STATUS.md`.
