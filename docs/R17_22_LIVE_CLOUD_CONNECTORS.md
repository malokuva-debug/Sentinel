# R17.22 DEV1 — Live cloud identity binding and collection provenance

## Implemented

- Strengthened the existing R10 read-only AWS IAM connector: before IAM collection, SENTINEL calls the official AWS STS `GetCallerIdentity` CLI operation and binds the returned 12-digit account ID and principal ARN to the exact registered, reviewer-approved account asset.
- Strengthened the existing Microsoft Entra ID connector: `az account show --output json` is parsed and the authenticated tenant GUID must match the exact registered tenant. Only minimal tenant/subscription/environment metadata is retained for response provenance; the signed-in user's display name/email is not copied into provenance.
- Strengthened the existing Google Cloud IAM connector: `gcloud projects describe` must return the exact approved project ID in ACTIVE state before the IAM policy is read.
- Added `backend/app/cloud_connectors_r1722.py` for strict provider identifier validation, identity binding and evidence provenance summaries.
- Connector results now return a provenance record binding the verified provider identity, read-only operation, evidence SHA-256 and explicit `credentials_persisted: false` statement.
- Existing R10 gates remain mandatory: approved authorization document, exact in-scope asset, separate independent reviewer-approved `connector_read` permission, named operator and exact confirmation phrase. The connector continues to use fixed argument arrays; no shell, arbitrary command, user-supplied endpoint or credential input is accepted.
- Autonomous assessment acceptance profile advanced to `r17.autonomous_infrastructure_assessment:v6` (revision 6). Existing v5 acceptance digests must be previewed and accepted again.

## Verification

- Provider identity binding tests cover AWS account and ARN matching, Azure tenant matching and metadata minimization, GCP exact project and ACTIVE state, and provenance digest validation.
- Regression batch: `python -m pytest -q tests/test_cloud_connectors_r1722.py tests/test_trusted_artifacts_r1721.py tests/test_vulnerability_validation_r1719.py tests/test_unified_execution_r172.py tests/test_scope.py` — 52 passed, 8 existing FastAPI lifecycle deprecation warnings.
- Live cloud CLI calls were not made in this build environment. Provider connectivity, actual IAM permissions, tenant/project configuration, pagination under real account scale and provider-specific API throttling remain to be validated in an explicitly authorized test tenant/account.

## Not implemented / limitations

- This is not a new AWS/Azure/GCP SDK connector. It hardens existing official CLI-backed read-only connectors and proves target identity binding before collection.
- AWS IAM collection is not AWS `SimulatePrincipalPolicy`; GCP and Azure effective permission evaluation is not implemented. Inventory policy statements are not proof of effective access.
- No cloud policy, account, role, group, user, key, resource or network configuration is modified.
- No database live connector, registry digest pull/attestation fetch, or advisory feed refresh is included in R17.22.
- No exploit execution, credential guessing, persistence, stealth, lateral movement or data extraction is added.

## Operator action

For cloud collection, configure the official provider CLI on the SENTINEL host using the provider's supported secure login flow. Do not paste access keys, refresh tokens or passwords into SENTINEL asset attributes. Create the exact registered cloud identity asset, obtain independent reviewer approval for `connector_read`, and use the exact confirmation phrase shown by the API. Use a dedicated least-privilege read-only role.
