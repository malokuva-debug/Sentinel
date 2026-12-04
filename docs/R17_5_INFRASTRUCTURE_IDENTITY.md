# SENTINEL R17.5 — Infrastructure and Identity Integration

**Checkpoint:** DEV1 · **Baseline:** R17.4 DEV1 · **Schema:** 20 (no schema migration)
**Classification:** partial development checkpoint; live-provider certification remains outstanding.

## Scope and preservation

R17.5 continues the existing R17.4 source tree. It preserves the R5 canonical asset/project scope, R8 infrastructure stores, R9 wireless inventory, R10 identity stores and normalizers, R17.2 reviewer-approved job execution, and R17.4 assessment orchestration/evidence lifecycle. No historical module was replaced.

## New R17.5 execution adapters

All live adapters are registered with the existing R17.2 execution engine and the R17.4 assessment stage allowlists. They therefore require a current approved project authorization, exact in-scope linked asset, active operator membership, independent reviewer approval, and execution-time revalidation.

| Adapter | Actual operation | Evidence status / boundary |
|---|---|---|
| `r8.dns_assessment` | System resolver A/AAAA address inventory for exact registered host | Machine-observed resolver output; no DNSSEC validation |
| `r8.udp_assessment` | Empty UDP datagram reachability checks for 1–8 allowlisted ports | No response is inconclusive; not a UDP service fingerprint |
| `r8.tls_assessment` | TLS handshake, platform trust-chain and hostname verification, protocol/cipher/certificate metadata | Chain status is machine-verified against the runtime trust store |
| `r8.container_inventory` | Docker or Podman version, container list, batched image inspect metadata (tags/digests/OS/architecture/size) and bounded container inspect metadata | Local host only; Docker default context must be local; remote Podman environment variables are refused; capped at 500 containers |
| `r8.kubernetes_inventory` | Version, namespaces, pods, deployments, services, roles/bindings, cluster roles/bindings and NetworkPolicies | Exact kubeconfig context must equal the registered cluster asset identifier; secrets are not queried; effective RBAC is not evaluated |
| `r8.cloud_inventory` | AWS EC2, Azure VM, or GCP Compute inventory through official CLI sessions | AWS account and Azure tenant are checked; GCP project is explicit; current AWS region/Azure subscription scope is not an organization-wide crawl |
| `r10.connector_read` | Calls the existing R10 read-only AD, Entra, AWS IAM, GCP IAM or local Windows connector under both R17.2 job approval and R10 provider/asset permission | Provider-native read-only calls; current operator CLI/Kerberos identity; Entra Graph pages bounded to 20 pages/20,000 objects |

Cloud commands use existing official CLI authentication. SENTINEL does not request or persist cloud credentials. IAM identity inventory remains in R10: AWS account authorization details and GCP project IAM policy are read-only; Entra collection now includes users, groups, service principals, directory roles and role assignments where Graph permissions permit.

## Network and identity enhancements

- Existing R8 TCP checks retain the exact linked asset and DNS-pinned address behavior.
- UDP checks are allowlisted, timeout-bounded and send only an empty datagram. They do not authenticate or send protocol commands.
- TLS checks use the platform trust store with hostname verification and return certificate subject, issuer, validity, SAN, negotiated TLS version and cipher.
- DNS output is explicitly resolver evidence; DNSSEC is not asserted.
- AD RootDSE collection now requests root-domain, configuration and schema naming contexts, domain/forest/DC functional-level metadata, Global Catalog readiness and supported LDAP/SASL metadata. The scoped LDAPS query retains paging and adds Kerberos encryption/SPN attributes.
- AD risk analysis flags DONT_REQUIRE_PREAUTH and DES/RC4 encryption-type indicators from userAccountControl and msDS-SupportedEncryptionTypes. These remain `Suspected` indicators pending review.
- Entra directory-role and role-assignment Microsoft Graph pages accept only HTTPS `graph.microsoft.com/v1.0` continuation URLs, with a 20-page/20,000-object bound. Groups and service principals use Azure CLI `--all` pagination.
- R10 normalization now de-duplicates principals, groups, resources, edges and identical policies across repeated pages while retaining group membership relationships.
- Docker/Podman and Kubernetes posture indicators can create `Suspected` R6 findings, with SHA-256 evidence records linked to the same R5 asset. They do not become confirmed vulnerabilities automatically.

## Operator-supplied evidence versus machine evidence

Firewall rules, route tables, segmentation diagrams, VPN configuration exports, SMB hardening records, LDAP signing/channel-binding configuration and GPO policy contents are not inferred from operator notes. Existing R8 review records remain `operator_review` and unverified. R17.5 does not claim multi-vantage segmentation verification, native SMB security negotiation, VPN authentication review, full GPO policy parsing, or LDAP signing/channel-binding enforcement validation.

## Resource bounds and failure handling

- No shell execution; commands use fixed argument arrays.
- Tool absence is returned as `unavailable`.
- Timeouts, output caps, invalid JSON, network errors, credential failures and permission errors are distinct outcomes.
- CLI rate-limit indicators (429, TooManyRequests, throttling, rate-limit, ResourceExhausted) receive at most two bounded retries. Authentication and permission failures are not retried.
- CLI stderr is secret-pattern redacted before it is returned.
- Container inspection is one bounded batch (maximum 500 IDs), not an unbounded per-container process loop.
- Kubernetes list calls use bounded chunk sizes; returned object arrays are capped.
- No container environment variables, Kubernetes Secrets or credential material are collected.

## R17.5 tests

New focused tests cover safe UDP/TLS port bounds, DNS validation and network failure, missing tools, invalid cloud scopes, permission/expired-credential errors, secret redaction, rate-limit retry, 500-container truncation/batched inspect, Kubernetes context validation, Graph continuation URL allowlisting, AD Kerberos risk indicators, duplicate identity normalization and R17.2 adapter registration.

The combined backend suite was run in bounded batches because a single monolithic run exceeded the command window. See `docs/R17_5_TEST_REPORT.md` for exact counts and limitations.

## Not certified / remaining work

- No controlled Docker Engine/Podman host, Kubernetes cluster, AWS account, Azure tenant/subscription, GCP project, AD forest or Entra tenant was available for end-to-end live verification in this environment.
- Azure VM inventory is the active subscription, not all subscriptions in a tenant. AWS EC2 inventory is the CLI's current region, not all regions. GCP Compute inventory is one exact project.
- AWS/Azure/GCP full infrastructure inventories, cloud policy analysis, resource graph traversal and provider-native throttling/expired-token fixtures need controlled tenant tests.
- Kubernetes RBAC is inventoried but effective permissions, aggregated roles and admission policy semantics are not computed.
- Container image CVE scanning, image layer analysis, registry inventory and runtime policy enforcement are not implemented.
- Entra conditional access, authentication methods/MFA registration, sign-in risk, PIM eligibility, nested group transitive membership and full service principal credential metadata are not collected.
- AD GPO policy contents, AD CS certificate templates, LDAP signing/channel binding configuration, forest-wide multi-domain crawl and native Kerberos KDC policy validation remain incomplete.
- Firewall, routing, segmentation and VPN assessments remain evidence-review workflows; SMB and LDAP protocol-native hardening negotiation is not implemented.
- No physical Windows/Kali/ARM64 integration or packaged frontend build was performed.

**Release decision:** R17.5 DEV1 is a verified code/test checkpoint with new bounded read-only integrations, not a production-certified infrastructure or identity assessment release.
