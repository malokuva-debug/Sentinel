# SENTINEL R8 — Network & Infrastructure Security

**Release:** R8 DEV1 · **Schema:** 8 · **Mode:** local-first, read-only by default

## What is implemented

### Scoped network service inventory

`POST /api/r8/projects/{project_id}/network/assess` performs bounded TCP connection observations against one asset ID already linked to the project. The project must be planned/active and its independently reviewed authorization document must still be approved and unexpired. It accepts at most 32 distinct ports from a curated common-service allowlist. It does not expand hostnames to subdomains, accept CIDR targets as scan destinations, follow redirects, send protocol payloads, authenticate, enumerate accounts, or attempt exploitation.

A successful TCP/TLS connection is recorded in `r8_services`; service nodes are added to the shared R5 asset graph with `exposes_service` relationships. TLS ports attempt a standard certificate-validating TLS handshake and record basic certificate metadata. A TLS verification/handshake error is represented separately as `open_tls_error`, not silently called closed. DNS resolution rejects loopback, link-local, multicast, unspecified, reserved and known cloud metadata addresses. Private addresses can be assessed only when the exact host is already registered and linked in the authorized project.

Supported inventory port families include SSH, FTP, Telnet, SMTP, DNS, HTTP/S, POP3/IMAP, RPC, NTP, SMB/NetBIOS, SNMP, LDAP/S, VPN protocols, NFS, PostgreSQL, MySQL/MariaDB, MSSQL, Oracle, MongoDB, Redis, Elasticsearch, RDP, VNC, WinRM, Docker API and Kubernetes API. The current probe is TCP reachability only; a port number is not proof of the service identity.

### Database inventory

`POST /api/r8/projects/{project_id}/databases/profiles` records PostgreSQL, MySQL/MariaDB, MSSQL, MongoDB, Redis, Oracle and Elasticsearch service metadata with standard port validation. No connection string, password, token, certificate private key or credential is accepted or stored. This is inventory metadata only; it does not log into a database or run SQL/administrative commands.

### Host configuration auditing

`POST /api/r8/projects/{project_id}/host-audit?asset_id=...` dispatches only to the local operating system and only when the linked asset matches the exact local hostname/FQDN. Linux checks read selected SSH, sudoers, kernel sysctl and logging indicators without storing raw configuration files. Windows uses a fixed, non-user-composable PowerShell query for firewall profiles, SMB settings, RDP state, local Administrators membership and selected remote services. It has a bounded timeout/output size and does not execute user-provided command fragments.

The host audit is intentionally partial. Linux does not yet enumerate every systemd service, package, firewall rule, sudo include or audit/logging policy. Windows audit needs validation on supported Windows versions and may expose local group member names; review exported evidence before sharing.

### Infrastructure inventory import and review

`POST /api/r8/projects/{project_id}/inventory/import` imports bounded, operator-supplied read-only inventory for Docker, Podman, Kubernetes, AWS, Azure, GCP, Linux, Windows, databases, firewalls, routing and DNS. It is evidence ingestion, not an assertion that SENTINEL ran the source tool. Secret-like fields are redacted by key before persistence; imported items are bounded to 500 and 1 MB.

`POST /api/r8/projects/{project_id}/network/reviews` stores operator-reviewed firewall exposure, segmentation, routing, DNS, TLS, VPN, LDAP and SMB evidence as `operator_review`, explicitly unverified. It does not infer segmentation from one vantage point.

### Graph and shared findings

`GET /api/r8/projects/{project_id}/inventory` returns linked assets, service observations, database profiles and observations. `GET /api/r8/projects/{project_id}/graph` returns the shared R5 graph. Exposed management/data ports create a low-confidence R6 `Suspected` exposure-risk record, not a claim that the service is vulnerable. Local host configuration observations with review conditions are correlated to R6 findings as `Suspected`.

## API inventory

- `GET /api/r8/adapters`
- `GET /api/r8/coverage`
- `GET /api/r8/projects/{id}/inventory`
- `GET /api/r8/projects/{id}/graph`
- `POST /api/r8/projects/{id}/network/assess`
- `POST /api/r8/projects/{id}/network/reviews`
- `POST /api/r8/projects/{id}/databases/profiles`
- `POST /api/r8/projects/{id}/inventory/import`
- `POST /api/r8/projects/{id}/host-audit` (alias `/host-audit/linux` retained)

## Adapter status and limitations

The adapter catalog reports platform/CLI availability for Docker, Podman, kubectl, Helm, AWS CLI, Azure CLI, gcloud and GVM. The catalog is a capability/readiness report, not an execution claim. Container runtime, Kubernetes RBAC/workload/network-policy, and cloud IAM/resource adapters are **not yet live query integrations** in DEV1. They must be added as fixed read-only argument-array commands with least-privilege identity checks, bounded output/timeouts, secret scrubbing and explicit project/resource scope before use. No cloud credentials are requested or persisted.

The service inventory does not yet provide UDP scanning, DNSSEC validation, full routing-table comparison, multi-vantage segmentation verification, protocol-native SSH/SMB/NFS/LDAP/VPN hardening tests, database authentication/configuration checks, Windows remote host auditing, package CVE inventory for container images, or automatic cloud resource discovery. Greenbone report ingestion remains an R6 capability and is not a substitute for R8 service-specific checks.

## Safety and remediation

- No automatic configuration changes exist in R8.
- No firewall, route, SSH, sudoers, Windows policy, service, container, Kubernetes or cloud setting is modified.
- Any future write workflow must have a separate human approval, change plan, pre-change backup, rollback plan and auditable confirmation.
- Network probes are limited to TCP connect/TLS handshake observations and are sequential, bounded and restricted to a linked project asset.
- Findings are evidence-led and remain `Suspected`/`operator_review` until human verification.

## Verification

The R8 test suite includes port allowlist/bounds, protocol-family mapping, metadata/loopback address rejection, adapter read-only declaration, database engine/port validation, authorization revocation, exact project asset enforcement, graph persistence, inventory secret redaction and operator-review status. It does not constitute a physical Windows, Docker, Kubernetes, AWS, Azure, GCP or Kali integration test.

## R17.5 extension

R17.5 adds reviewer-approved R17.2 adapters for DNS resolver inventory, bounded empty-datagram UDP reachability, TLS certificate-chain/hostname verification, local Docker/Podman container inventory, Kubernetes namespaces/workloads/RBAC/NetworkPolicies, and read-only AWS EC2/Azure VM/GCP Compute inventory. These are documented in `R17_5_INFRASTRUCTURE_IDENTITY.md`.

Container inventory is local-host only and bounded to 500 objects; Docker custom/remote contexts and remote Podman connections are refused. Kubernetes requires the selected context to exactly match the registered cluster asset. Cloud inventory uses official CLI sessions and explicit account/tenant/project checks, but AWS is limited to the current CLI region and Azure to the active subscription. These integrations have not been live-certified against external provider environments.

Firewall, routing, segmentation, VPN, SMB and LDAP security policy records remain operator-supplied `operator_review` evidence unless separately verified. DNSSEC, multi-vantage segmentation, native SMB/VPN/LDAP negotiation, image CVE scanning and effective Kubernetes RBAC evaluation remain out of scope for this checkpoint.
