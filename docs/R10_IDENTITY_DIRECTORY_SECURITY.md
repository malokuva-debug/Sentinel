# R10 — Identity and Directory Security

R10 adds a project-scoped identity assessment workspace. It is read-only with respect to source identity systems. SENTINEL writes inventory snapshots, evidence, findings, permissions and remediation-tracking records only to its own database.

## Supported inventory sources

- **Active Directory:** read-only LDAPS inventory via `ldapsearch` with the operator's current Kerberos GSSAPI ticket, plus normalized JSON export import. The live search enumerates domains, users, groups, computers/domain controllers, OUs, trust objects, GPO container metadata and delegation indicators. It does not collect GPO policy settings or AD CS certificate templates.
- **Microsoft Entra ID:** Azure CLI read-only user listing (`az ad user list --all --output json`) when installed. The active CLI tenant is checked against the exact approved tenant asset first. Groups, directory roles, conditional access and full MFA coverage require additional read-only collection and are not claimed as complete.
- **AWS IAM:** AWS CLI `sts get-caller-identity` identity check followed by `iam get-account-authorization-details` with User/Group/Role/LocalManagedPolicy filters. Account ID must match the approved asset.
- **Google Cloud IAM:** `gcloud projects get-iam-policy` read-only query. The project ID must match the approved project asset.
- **Windows local identity:** fixed PowerShell read-only collection of local users, groups, Administrators membership, `net accounts` password-policy output and the local RDP enablement registry value, only when the exact linked asset matches the local host. Local SAM cannot reliably establish MFA coverage; it is reported as unknown. Physical Windows validation has not been performed.
- JSON import supports offline approved exports and fixtures for all listed providers.

## Authorization model

1. The assessment project must be active and linked to the exact identity asset.
2. The current project authorization document must remain approved and unexpired.
3. A separately authenticated reviewer (not the document uploader) grants exact-asset, provider-specific read-only operations.
4. The operator provides a name and exact typed confirmation for imports or live connector runs.
5. Permissions and authorization are rechecked at execution. Reviewer revocation immediately blocks later operations.
6. Activity, operator, confirmation hash, outcome and evidence hash are recorded in the audit chain.

R10 operations are limited to inventory import, directory/identity/policy read, local identity audit and fixed connector read. There are no identity write operations.

## Inventory and graph

Schema 10 adds normalized principals, groups, resources, edges, policy evidence, identity findings, remediation records, exact-target permissions and activity records. The graph renders imported `principal -> group -> resource` relationships. It is not an effective-permission calculator; inherited access, nested group resolution and provider-specific authorization semantics must be independently validated.

Secret-like keys (password, token, secret, credential, private key and access key variants) are redacted before persistence. Imported payloads are size/item bounded. Risk findings are marked `Suspected` and deduplicated by project, asset, check and subject.

## Risk coverage

Conservative evidence heuristics cover privileged identities, MFA-disabled metadata, sensitive administrative groups, broad/wildcard permissions, trust metadata, unconstrained delegation indicators, AD CS certificate-template indicators, LDAP signing/channel-binding indicators, legacy Kerberos encryption/pre-authentication indicators, password-policy indicators and local Administrators membership. These heuristics are not proof of exploitability or effective access.

Remediation states (`planned`, `in_progress`, `implemented`, `verified`, `accepted_risk`, `rejected`) track work in SENTINEL only. Marking a finding verified does not change a source account or policy and should be backed by independent retest evidence.

## API

- `GET /api/r10/coverage`
- `GET /api/r10/adapters`
- `POST /api/r10/projects/{id}/permissions`
- `POST /api/r10/projects/{id}/permissions/{permission_id}/revoke`
- `GET /api/r10/projects/{id}/permissions`
- `POST /api/r10/projects/{id}/inventory/import`
- `POST /api/r10/projects/{id}/connectors/read?provider=entra_id|aws_iam|gcp_iam|windows_local`
- `GET /api/r10/projects/{id}/inventory`
- `GET /api/r10/projects/{id}/graph`
- `GET /api/r10/projects/{id}/findings`
- `POST /api/r10/projects/{id}/findings/{finding_id}/remediation`
- `GET /api/r10/projects/{id}/activity`

## Limitations and validation

- Active Directory live LDAPS inventory uses the existing Kerberos GSSAPI ticket and is read-only; no password is requested or stored. GPO policy-setting collection, AD CS certificate-template collection and native Kerberos configuration validation remain unimplemented; import approved JSON evidence for those areas.
- Entra connector currently queries users only; no native Conditional Access, MFA registration, group membership, role assignment or service-principal enumeration.
- AWS account authorization detail retrieval is read-only; no policy simulator/effective-access evaluation, Organizations traversal or IAM Access Analyzer integration.
- GCP connector currently retrieves one project IAM policy; no organization/folder crawl, asset inventory, policy analyzer or service-account key metadata scan.
- Windows local audit code is fixed/read-only but has not been exercised on a physical Windows host; local password-policy/MFA configuration collection is partial.
- No provider credentials are collected or stored by SENTINEL. CLI adapters use the operator's existing CLI session; ensure it is the intended read-only identity.
- No physical AD, Entra, AWS, GCP or Windows tenant integration was available in this build environment.
- Full frontend production build remains unverified because React/Lucide dependencies are not installed in the restricted environment.

## Explicit exclusions

No credential theft, password spraying, account takeover, password reset, account/group changes, unauthorized ticket manipulation, trust changes, policy writes, MFA disabling or privilege escalation actions are implemented.

## R17.5 extension

R17.5 adds `r10.connector_read` to the R17.2 approval-gated assessment adapter allowlist. Active Directory RootDSE collection requests forest/domain/schema naming contexts and functional-level metadata; scoped LDAPS inventory adds Kerberos encryption/SPN attributes and flags DONT_REQUIRE_PREAUTH and DES/RC4 indicators as `Suspected` findings. Entra CLI collection now includes users, groups and service principals, plus Microsoft Graph directory roles and role assignments when the active tenant has the required Graph permissions. Graph continuation links are accepted only from HTTPS `graph.microsoft.com/v1.0`, bounded to 20 pages/20,000 objects.

Entra conditional access, MFA registration/authentication methods, sign-in risk, PIM eligibility, transitive nested group membership and full service-principal credential metadata remain incomplete. AD GPO policy contents, AD CS templates and LDAP signing/channel-binding policy verification remain incomplete. See `R17_5_INFRASTRUCTURE_IDENTITY.md` and `R17_5_TEST_REPORT.md`.
