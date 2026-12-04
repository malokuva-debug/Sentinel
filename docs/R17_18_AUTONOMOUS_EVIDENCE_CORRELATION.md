# R17.18 DEV1 — Autonomous Infrastructure Evidence Correlation

## Purpose
R17.18 extends the R17.17 multi-infrastructure coordinator without replacing its authorization, exact-scope, acceptance-digest, per-asset job, independent reviewer, cancellation or audit controls. The profile revision is `r17.autonomous_infrastructure_assessment:v2`; prior R17.17 acceptance digests are intentionally invalid for the expanded module set and operators must preview and accept the revised profile again.

## Added coverage
- **Database assets:** correlate the exact asset's R8 database profile, service observations, infrastructure observations and R6 findings. If the database service asset was created from an R8 profile, its exact `parent_asset_id` is used only to retrieve that parent profile. The adapter does not connect to or log in to the database.
- **Identity/directory assets:** correlate principals, groups, resources, relationship edges and identity findings for the exact asset ID from R10 records. No provider query is issued by this evidence snapshot.
- **Local Windows hosts:** invoke the existing R8 local host posture audit only if the registered identifier exactly matches the SENTINEL machine's hostname/FQDN. This uses the existing Linux/Windows implementation and stores its observations under the existing project evidence model.
- **Container assets:** use existing Docker/Podman inventory only when exact local host and runtime metadata are registered. Remote runtime management is not attempted.

## Permission-gated work remains separate
- Database authentication/configuration auditing requires a dedicated least-privilege database connector, an exact connection reference, and separate authorization/approval. No database credentials are accepted by this milestone.
- Active Directory, Entra ID, AWS IAM and GCP IAM connector reads continue to require the existing R10 reviewer-approved provider permission and exact operator confirmation. R17.18 does not synthesize or bypass that confirmation.
- Source-code/SBOM analysis and R11 controlled validation remain in their existing workflows; R17.18 correlates existing evidence rather than silently launching a separate workflow with different permissions.
- Container image CVE analysis, effective cloud/Kubernetes IAM evaluation, active wireless/Bluetooth testing and exploit-chain validation are not claimed as implemented.

## API compatibility
The existing `/api/r17.17/*` routes remain as compatibility paths for the autonomous assessment workspace. Their catalogue and acceptance phrase identify the R17.18 profile. No database schema migration is introduced.

## Safety and evidence semantics
All newly added adapters are read-only project-record correlation or the existing local posture audit. They return evidence with an explicit source and whether any live provider query/login occurred. A completed snapshot means records were correlated, not that compromise or vulnerability was proven. Findings retain their existing confidence/status labels; no confirmed exploit is inferred.
