# R17.20 DEV1 — Registered Artifact Posture Analysis

R17.20 adds deterministic analysis of explicitly registered structured evidence on the exact asset being assessed.

## Supported evidence

- CycloneDX/SPDX-like normalized SBOM component objects supplied in `assets.attributes.sbom.components`. The analyzer reports CVE identifiers already present in each component's `known_vulnerabilities` list. It does not query an advisory feed, infer affected version ranges, or assert exploitability.
- IAM policy documents supplied in `assets.attributes.iam_policy_documents`. Static checks flag wildcard actions/resources and wildcard principals for contextual review. It does not simulate effective permissions, resolve trust chains, or query a cloud provider.
- Database posture booleans supplied in `assets.attributes.database_security_settings`: `require_ssl`, `remote_admin`, `public_bind`, and `audit_logging`. Only expected-value deviations are emitted; arbitrary values and secret-like fields are not copied into output.

## Execution and safety

The autonomous per-asset coordinator revalidates the current authorization, exact asset registration, scope, exclusions, inventory digest and immutable acceptance before reading the asset attributes. The analyzer accepts structured JSON only. It does not open paths, execute commands, authenticate to databases, call cloud APIs, mutate policies, or download packages. A fresh acceptance is required because the assessment profile changed from v3 to v4.

All outputs are posture observations, not confirmed vulnerabilities. `confirmed_vulnerabilities` remains zero. CVE references require advisory/version verification; wildcard IAM patterns require contextual permission analysis; database settings require validation against the actual engine and deployment context.

## Limits

No live database connectors, cloud IAM simulation, container registry/SBOM generation, CVE feed synchronization, or lab exploit validators are implemented in this milestone. Artifact provenance and authenticity depend on the upstream collection process and are not independently attested here.
