# Changelog — R10

## 10.0.0-dev1
- Inspected and retained the complete R9 codebase and existing R3–R9 data models.
- Added additive schema 10 for identity principals, groups, resources, relationships, policy evidence, findings, remediation, exact-target permissions and operator activity.
- Added normalized AD, Entra, AWS IAM, GCP IAM, Windows local and generic inventory parsers; added read-only LDAPS/GSSAPI Active Directory inventory with secret-field redaction and bounded payloads.
- Added fixed read-only CLI queries for Azure CLI, AWS CLI and gcloud with tenant/account/project matching; fixed PowerShell local host inventory when running on Windows.
- Added privilege graph, conservative identity risk heuristics, findings and remediation tracking.
- Added independent reviewer, exact asset, operation, named operator, explicit confirmation, expiry/revocation and audit enforcement.
- Added Identity & Directory Security workspace: Directory Explorer, Identity Inventory, Groups & Permissions, Privilege Graph, Policy Auditor, Identity Findings, Permissions & Audit.
- No source identity configuration or account changes are implemented.
