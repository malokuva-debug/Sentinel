# Changelog — R17.5 DEV1

- Added `backend/app/infrastructure_r175.py` with bounded read-only UDP, DNS, TLS-chain verification, Docker/Podman, Kubernetes and cloud CLI helpers.
- Added approval-gated R17.2 adapters, also enabled in R17.4 assessment plans: `r8.dns_assessment`, `r8.udp_assessment`, `r8.tls_assessment`, `r8.container_inventory`, `r8.kubernetes_inventory`, `r8.cloud_inventory`.
- Added local-only runtime/context safeguards and exact Kubernetes context-to-asset matching.
- Added R6 suspected-risk correlation and SHA-256 evidence for privileged containers, host namespace use, sensitive writable mounts, Kubernetes host namespaces, hostPath, privileged containers and wildcard RBAC rules.
- Expanded AD RootDSE/forest metadata and Kerberos pre-authentication/encryption posture indicators.
- Added `r10.connector_read` so live AD/Entra/AWS IAM/GCP IAM/Windows identity reads can be scheduled as reviewer-approved assessment jobs. Expanded Entra ID live read-only collection to groups, service principals, directory roles and role assignments where permissions permit, with bounded Graph pagination.
- Added stable de-duplication of normalized identity principals, groups, resources, edges and policies.
- Added bounded CLI throttling retries and secret-pattern redaction.
- No database migration; schema remains 20.
- Release remains a partial development checkpoint pending live controlled environment verification.
