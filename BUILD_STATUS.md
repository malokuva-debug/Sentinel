# SENTINEL AI — SAVE / RESUME CHECKPOINT

## Current milestone: R17.29 DEV1 — Verified HTTPS Trust and Runtime Wiring

**Version:** `17.29.0-dev1`  
**Source baseline:** cumulative R17.28 DEV1 source, continued in place; all prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.29 implementations
- Extended `backend/app/lab_http_transport_r1728.py` with optional deployment-managed CA bundle support. `configure_httpx_lab_runtime(auth_resolver=..., ca_bundle=...)` validates an absolute, regular, non-symlink PEM trust-bundle path at trusted startup. The transport uses an explicit verified SSL context; certificate-chain and hostname/IP-SAN verification remain enabled. No `verify=False`, test CA, private key or credential is included in the source archive.
- Added a real local HTTPS acceptance test. It generates an ephemeral test CA and a short-lived certificate with `127.0.0.1` IP SAN, starts a disposable loopback TLS server and verifies the response using the deployment-CA configuration.
- Added runtime wiring acceptance: tests obtain the registered issuer and HTTP requester through `get_lab_http_runtime()` and execute the four-case two-principal matrix through those callbacks. The unconfigured runtime is verified to return no callbacks.
- Updated `docs/R17_27_AUTHENTICATED_ISOLATED_LAB.md` with the R17.29 CA trust and deployment integration contract.
- No schema migration; schema remains 23. No assessment acceptance-profile change: the fixed four-request capability and approval scope are unchanged.

### R17.29 verification
- Focused R17.27 + R17.28/R17.29 transport tests: **14 passed, 0 failed**.
- Combined R17.27/R17.28/R17.29 transport, R17.26 connector, R17.23 offensive-assessment, R17.17/R17.18 coordinator regression: **37 passed, 0 failed**, with 8 existing FastAPI lifecycle deprecation warnings.
- Unified execution R17.2 regression: **26 passed, 0 failed**, with 8 existing FastAPI lifecycle deprecation warnings.
- `python -m compileall -q backend tests`: PASS.
- `bash -n install.sh`: PASS.
- `python -m json.tool frontend/package.json`: PASS.
- HTTPS test uses a disposable local server and generated test CA; TLS verification is enabled and the IP SAN is validated.
- Runtime callback test uses the registered callbacks rather than passing the requester directly.
- Broader coordinator/unified regression and packaging checks are recorded below after execution; no full monolithic suite or production acceptance is claimed.

### R17.29 source archive
- Cumulative source archive: `SENTINEL_AI_R17_29_DEV1_SOURCE.zip`.
- Detached checksum file: `SENTINEL_AI_R17_29_DEV1_SOURCE.zip.sha256`.
- Archive integrity and detached checksum are verified after packaging. The archive does not contain its own checksum.

### R17.29 limitations
- Synthetic-principal token issuance remains deployment-owned and is not supplied/configured in this archive.
- HTTPS acceptance is local-only with a generated ephemeral test CA; no real deployment trust store or identity provider was exercised.
- SQLi/SSRF disposable-clone regression validators remain unimplemented. No customer/public/production target was contacted. Production remains NO-GO.

---

## Current milestone: R17.28 DEV1 — Concrete Loopback Lab Transport and Acceptance

**Version:** `17.28.0-dev1`  
**Source baseline:** cumulative `SENTINEL_AI_R17_26_DEV1_SOURCE.zip`, continued in place; prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.28 implementations
- Added `backend/app/lab_http_transport_r1728.py` with a concrete HTTPX transport. It accepts numeric loopback destinations only; fixed GET; no redirects, ambient proxies, cookies, retries or connection reuse; TLS certificate verification; 5-second timeout; streamed 16 KiB response cap; JSON-only success parsing; denial bodies discarded.
- Added `configure_httpx_lab_runtime(auth_resolver=...)` to wire the concrete transport to a deployment-owned synthetic-principal issuer. No issuer, tokens, secrets or production identity-provider configuration are bundled.
- Added `tests/test_lab_http_transport_r1728.py`, including a real local loopback HTTP server and end-to-end four-request matrix: own-object allow for each synthetic principal and cross-object deny for each. Additional tests cover redirects, public-origin rejection, policy downgrade and oversized response.
- Focused R17.27 + R17.28 tests: **12 passed, 0 failed**.
- Combined R17.27/R17.28 transport, R17.26 connector, R17.23 offensive-assessment, R17.17/R17.18 coordinator regression: **35 passed, 0 failed**, with 8 existing FastAPI lifecycle deprecation warnings.
- Unified execution R17.2 regression: **26 passed, 0 failed**, with 8 existing FastAPI lifecycle deprecation warnings. One stale R17.18 test expectation was updated from profile v9 to v10, matching the already-shipped R17.27 profile.
- No schema migration and no acceptance-profile change; the R17.27 four-request capability and approval scope are unchanged.

### R17.28 limitations
- The token issuer remains deployment-supplied. No real identity provider or production credentials are configured.
- The live local transport acceptance used HTTP on numeric loopback; TLS certificate validation is enforced in code but a local HTTPS/test-CA acceptance has not yet been run.
- No customer application, public target, cloud tenant or production system was contacted.
- SQLi/SSRF disposable-clone validators remain unimplemented. Production remains NO-GO.

### R17.27 implementations
- Added `backend/app/security_integrations_r1727.py` with a fixed four-request, authenticated two-synthetic-principal canary matrix for explicitly registered loopback isolated labs.
- Enforces `environment=isolated_lab`, `isolated_lab=true`, exact origin/registered-host binding, loopback-only origin, two distinct `synthetic:` principals, and two distinct `canary-` object IDs.
- Only fixed GET requests to `/__sentinel/canary/{id}` are possible. The adapter passes no-redirect, no-proxy, no-cookie, no-retry, TLS-verification, 5-second timeout and 16 KiB response-cap requirements to a deployment-injected transport.
- Authentication and transport callbacks are injected through `configure_lab_http_runtime`; if not configured, the unified adapter returns `not_configured` and sends zero requests. No callback is configured in this archive.
- Registered `r17.27.two_principal_authenticated_lab_http` in the unified execution engine and integrated it into the R17.23 per-asset assessment flow only when an exact `lab_two_principal_http` configuration is present on a registered isolated-lab asset.
- Advanced autonomous assessment acceptance profile to `r17.autonomous_infrastructure_assessment:v10`, revision 10. Existing acceptance digests require a fresh preview and explicit acceptance.
- Added `tests/test_security_integrations_r1727.py`, `docs/R17_27_AUTHENTICATED_ISOLATED_LAB.md`, `R17_27_DEV1_MANIFEST.md`, and `CHANGELOG_R17_27.md`. Frontend package version is `17.27.0-dev1`.
- No database migration; schema remains 23. Existing authorization/reviewer/approval gates remain unchanged.

### R17.27 verification
- Focused R17.27 + R17.26 + R17.25 + R17.23 + unified-execution + assessment-orchestration regression: **67 passed, 0 failed**, with 8 existing FastAPI lifecycle deprecation warnings.
- `python -m compileall -q backend tests`: PASS.
- `bash -n install.sh`: PASS.
- `python -m json.tool frontend/package.json`: PASS.
- Tests use fake authentication and HTTP callbacks; no live network request or application authentication was performed.
- No full monolithic test-suite pass is claimed. Frontend build/browser E2E, Windows-native validation and live integrations were not run.

### R17.27 limitations (historical; R17.28 transport now implemented)
- Runtime authentication/transport callbacks are deployment-injected and not configured in this archive; live authenticated lab execution is therefore not enabled by default.
- The loopback canary test validates only the exact two synthetic users and two synthetic objects supplied; it is not a general application security proof.
- Disposable-clone SQL injection and SSRF regression validators are **not implemented**. No exploit payloads, arbitrary SQL, credential attacks, persistence, lateral movement, stealth, destructive actions or data extraction were added.
- Native live Azure/GCP policy collection, production secret-manager/driver wiring, live database/registry acceptance, frontend build, Windows-native acceptance, clean install/upgrade/rollback and independent security review remain outstanding.
- Production remains NO-GO.

### Exact next actions
1. Supply and independently validate a deployment-owned synthetic-principal token issuer; the source archive intentionally leaves identity-provider setup unconfigured. Keep all checks on registered loopback isolated labs.
2. Add non-destructive SQLi/SSRF regression checks only for disposable clones and operator-owned callback sinks, using inert canaries and no data extraction.
3. Complete provider-native read-only Azure/GCP evidence collection and wire deployment-specific secret manager, PostgreSQL/MySQL drivers and OCI workload identity; run isolated least-privilege/TLS/egress acceptance.
4. Run complete backend regression, frontend lockfile/build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before any production GO decision.

---

# SENTINEL AI — SAVE / RESUME CHECKPOINT

## Current milestone: R17.26 DEV1 — Deployment-Bound Connectors and Pinned OCI Egress

**Version:** `17.26.0-dev1`  
**Source baseline:** cumulative R17.25 DEV1 archive, continued in place; prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.26 implementations
- Added `backend/app/security_integrations_r1726.py`.
- Added per-operation PostgreSQL secret-manager resolution. It binds exact host/database, requires `sslmode=verify-full`, passes the expected server hostname to the driver factory, performs only existing fixed metadata queries, and clears secret-like fields in a `finally` block.
- Added per-operation MySQL secret-manager resolution. It binds exact host/database, requires a CA reference and driver certificate + hostname verification flags, executes a read-only transaction and fixed metadata queries, verifies server hostname/database/TLS cipher, and clears secret-like fields.
- Added OCI manifest retrieval with exact hostname/repository/digest binding, explicit egress CIDR checks for every DNS answer, strict single-IP pinning, HTTPS SNI/certificate hostname verification, no ambient proxy, bounded manifest response, and optional short-lived workload-identity token callback with expiry validation. No redirects, layer downloads or image execution.
- Added `tests/test_security_integrations_r1726.py` and `docs/R17_26_DEPLOYMENT_BOUND_CONNECTORS.md`. Frontend package version is `17.26.0-dev1`; no frontend code or dependency changes.
- No database migration; schema remains 23. Existing authorization/reviewer/approval gates are unchanged.

### R17.26 verification
- R17.26 focused connector tests: **7 passed, 0 failed**.
- R17.24 + R17.22 + R17.23 regression: **20 passed, 0 failed**.
- Unified execution + scope + R17.17/R17.18 coordinator regression: **42 passed, 0 failed, 8 existing FastAPI lifecycle deprecation warnings**.
- R17 security-boundary suite: **31 passed, 0 failed, 8 existing FastAPI lifecycle deprecation warnings**.
- Total: **112 passing test executions across four separate batches**; no monolithic full-suite pass is claimed.
- `python -m compileall -q backend tests`: PASS. `bash -n install.sh`: PASS. `python -m json.tool frontend/package.json`: PASS.
- Frontend build not run because `frontend/package-lock.json` and `frontend/node_modules` are absent. Windows-native/browser E2E not run.
- Tests use fake secret managers/drivers, controlled DNS and a mocked OCI fetcher. No live provider, database or registry was contacted.

### R17.26 limitations
- Connector primitives are not wired to a named production secret manager, driver package, cloud identity provider or UI. Deployments must inject and validate those components.
- Native Azure/GCP policy collection, authenticated two-synthetic-user lab HTTP execution, and disposable-clone SQLi/SSRF validators are not implemented in this milestone.
- MySQL driver flags and CA references must be validated against the actual selected driver; mocked tests do not prove runtime TLS behavior.
- OCI egress CIDRs must be narrow deployment-controlled ranges. The initial implementation intentionally rejects DNS answers with more than one IP; production DNS/egress behavior still requires live acceptance.
- Frontend build/browser E2E, Windows-native acceptance, clean install/upgrade/rollback, live isolated integration tests and independent security review remain outstanding. Production remains NO-GO.

### Exact next actions
1. Implement provider-native Azure and GCP policy collection with full ancestry, group resolution, deny/PIM/condition semantics and provider-issued authorization comparison.
2. Add authenticated two-synthetic-user lab HTTP adapters and safe SQLi/SSRF regression validators restricted to disposable clones and operator-owned callback sinks.
3. Wire connector callbacks to deployment-specific secret manager, PostgreSQL/MySQL drivers and OCI workload identity; run isolated live least-privilege/TLS/egress tests.
4. Run complete backend regression, frontend lockfile/build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before any production GO decision.

---
# SENTINEL AI — SAVE / RESUME CHECKPOINT

## Current milestone: R17.25 DEV1 — Provider Snapshot Evaluation and Lab Isolation

**Version:** `17.25.0-dev1`  
**Source baseline:** cumulative R17.24 DEV1 archive, continued in place; all prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.25 completed implementations — 2026-12-03
- Added `backend/app/security_integrations_r1725.py` with expanded Azure RBAC and GCP IAM hierarchy snapshot evaluators, ephemeral secret-reference PostgreSQL connector primitive, fixed read-only MySQL metadata connector, allowlisted HTTPS OCI manifest retrieval, and synthetic two-principal canary authorization matrix verification.
- Azure evaluator binds exact tenant/subscription/principal and target scope; evaluates supplied ancestor scopes, management/data actions, exclusions and deny precedence. Conditions and PIM eligibility without active grants are explicitly indeterminate.
- GCP evaluator consumes supplied organization/folder/project policy chain and group-membership evidence; supports custom role maps, deny precedence/exceptions, and reports missing/conditional evidence as indeterminate.
- Added unified execution adapters `r17.25.azure_iam_snapshot_evaluator`, `r17.25.gcp_iam_hierarchy_snapshot_evaluator`, and `r17.25.two_principal_canary_matrix`. They read only the exact registered asset attributes and perform zero provider or application authentication calls.
- Integrated the optional Azure/GCP snapshot evaluations and isolated-lab canary matrix into the R17.23 assessment result when exact structured evidence is registered.
- PostgreSQL connector accepts only opaque external secret-manager references and injected resolver/driver callbacks; checks configured host/database and TLS, runs fixed metadata queries, and clears resolved credential fields after use.
- MySQL connector runs fixed metadata-only queries in a read-only transaction and requires TLS cipher plus exact server hostname/database binding.
- OCI retrieval fetches only an allowlisted HTTPS manifest for an exact repository and immutable SHA-256 digest; redirects blocked, 4 MiB cap, optional ephemeral bearer token callback, no layers fetched and no image execution.
- Canary matrix requires two distinct synthetic principals and two synthetic canary object IDs; checks expected own-object allow/cross-object deny and rejects duplicate, missing, unexpected or misbound evidence.
- Advanced acceptance profile to `r17.autonomous_infrastructure_assessment:v9`, revision 9. Existing v8 acceptances require a fresh preview and explicit acceptance.
- No database migration; schema remains 23.

### R17.25 verification
- R17.25 + R17.24 integration batch: **18 passed**.
- Autonomous assessment profile/coordinator regression: **10 passed, 8 existing FastAPI lifecycle deprecation warnings**.
- Unified execution + scope regression: **32 passed, 8 existing FastAPI lifecycle deprecation warnings**.
- Security-boundary regression: **31 passed, 8 existing FastAPI lifecycle deprecation warnings**.
- R17.21–R17.23 offensive/cloud/provenance regression: **20 passed**.
- R15 reporting + R17.19 evidence + R17.20 posture regression: **44 passed, 8 existing FastAPI lifecycle deprecation warnings**.
- Total: **155 passing test executions across six separate batches**; not a monolithic full-suite run. A combined multi-suite command timed out during the security-boundary suite; that suite was rerun separately and passed.
- `python -m compileall -q backend tests`: PASS. `bash -n install.sh`: PASS.
- Frontend build not run: `frontend/package-lock.json` and `frontend/node_modules` are absent. Windows-native and browser E2E checks not run.
- Test connectors use injected fake database drivers, monkeypatched registry retrieval and local structured snapshots. No live cloud account, database, OCI registry or application authentication was contacted.

### R17.25 explicit limitations
- Azure and GCP evaluators are snapshot-based, not full provider-native authoritative effective-permission engines. Complete management-group/org ancestry, group memberships, deny policies, conditional expressions, PIM state and policy freshness must be supplied; incomplete evidence is indeterminate.
- Database connector primitives are not yet exposed through a production connection-reference UI or wired to a named secret manager/driver package. A trusted deployment must supply the secret resolver and connection factory.
- OCI manifest retrieval primitive is not yet wired to a configured production registry identity provider or live DNS/network egress policy. No live registry test has been performed.
- Canary matrix evaluates registered synthetic observations only; it does not authenticate to a live application or independently prove production IDOR.
- SQLi/SSRF active validators against disposable clones and operator-owned callback sinks remain unimplemented. Existing R17.24 active web validator remains loopback-only GET header/CORS checking.
- Frontend lockfile/build/browser E2E, Windows-native runtime, clean install/upgrade/rollback, live isolated provider/database/registry tests and independent security review remain outstanding. Production remains NO-GO.

### Exact next actions
1. Add deployment-specific secret-manager and DB driver integrations with secret rotation, TLS hostname verification and live isolated PostgreSQL/MySQL least-privilege tests.
2. Configure OCI registry workload identity/token exchange, DNS/egress allowlisting and live immutable manifest/attestation retrieval tests.
3. Implement provider-native Azure and GCP policy collection with complete ancestry, group resolution, deny/PIM/condition semantics and compare results to provider-issued authorization checks.
4. Add authenticated two-synthetic-user lab HTTP adapters and safe SQLi/SSRF regression validators on disposable clones with owned callback sinks.
5. Run full backend suite, frontend build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before production GO.

---
## Current milestone: R17.23 DEV1 — Evidence-Led Offensive Assessment Planning

**Version:** `17.23.0-dev1`  
**Source baseline:** cumulative R17.22 DEV1 archive, continued in place; all earlier milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.23 completed implementations — 2026-12-03
- Added `backend/app/offensive_assessment_r1723.py`: bounded vulnerability research mapping, safe validation playbooks, API/input/service/cloud identity attack-path hypotheses, one-time isolated-lab canary challenge generation, Ed25519 canary receipt verification, and assessment report previews with integrity hashes.
- Integrated `r17.23.offensive_assessment` into the existing exact-asset autonomous coordinator. It correlates only registered findings, service evidence and identity edges for that asset. Signed advisory snapshots are reused only when R17.21 signature verification succeeds.
- Research/playbooks cover transport/header issues, CORS, candidate SQL injection, SSRF, IDOR, API authorization boundaries and signed component advisories. Active test plans explicitly require controlled test identities, synthetic objects, isolated clones or operator-owned canary sinks.
- Cloud attack-path output is a hypothesis from existing identity findings/edges; it does not claim effective permissions or assume roles.
- Canary receipt verification is bound to exact asset, job, target reference and nonce, and accepts only a signed preinstalled-agent receipt marked `isolated_lab`. It does not prove arbitrary code execution or production access.
- Assessment output includes a per-asset report preview; existing R15 independent report approval/publishing remains separate.
- Advanced acceptance profile to `r17.autonomous_infrastructure_assessment:v7`, revision 7. Existing v6 acceptances require a fresh preview and explicit acceptance.
- No database migration; schema remains 23.

### R17.23 verification
- Focused regression batch: **58 passed, 8 warnings** in 15.89 seconds (`test_offensive_assessment_r1723`, R17.22 cloud connectors, R17.21 trusted artifacts, R17.19 evidence validation, R17.2 unified execution, scope).
- Security boundary regression: **31 passed, 8 warnings** in 30.04 seconds (`test_r17_security_boundary.py`).
- A broader combined run including analyst/worker suites exceeded the 120-second command limit; it was not counted as a pass. Component focused suites above completed successfully.
- `python -m compileall -q backend tests`: PASS. `bash -n install.sh`: PASS. ZIP integrity and SHA-256 are verified after packaging.
- No live external target, cloud provider, database, registry or lab agent was contacted. Canary verification was tested with generated local Ed25519 test keys only.

### R17.23 explicit limitations
- This milestone adds research and validation planning, not exploit payload execution. No arbitrary code execution, shell access, credential attacks, persistence, stealth, lateral movement, destructive testing or data extraction.
- Candidate attack paths and advisory matches are not confirmed vulnerabilities or proof of exploitability.
- Canary receipts prove only that a trusted preinstalled lab agent signed the exact challenge receipt; they do not establish arbitrary execution or production compromise.
- Provider-native effective-permission simulation, live database connectors, container registry digest/attestation retrieval, active isolated-lab exploit validators and live provider integration tests remain outstanding.
- Frontend lockfile/build/E2E, Windows-native validation, clean install/upgrade/rollback and independent security review remain outstanding. Production remains NO-GO.

### Exact next actions
1. Implement provider-native effective-permission analysis for exact approved AWS/Azure/GCP principals and resources, read-only and separately permission-gated.
2. Add least-privilege TLS database metadata connectors and immutable container-registry digest/attestation retrieval.
3. Implement dedicated active validators only in isolated lab targets, using synthetic accounts/data and strict impact caps; require independent review and per-operation scope revalidation.
4. Persist report previews through existing R15 report draft/approval workflow and test HTML/PDF/JSON exports.
5. Run live isolated cloud/database/registry tests, frontend build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before production GO.

---

## Current milestone: R17.22 DEV1 — Live Cloud Identity Binding and Collection Provenance

**Version:** `17.22.0-dev1`  
**Source baseline:** cumulative R17.21 DEV1 source, continued in place; all previous milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.22 completed implementations — 2026-12-03
- Added `backend/app/cloud_connectors_r1722.py` with strict AWS account/ARN, Azure tenant and GCP project identity binding plus evidence provenance validation.
- Hardened the existing R10 AWS IAM connector to verify AWS STS `GetCallerIdentity` account and principal ARN against the exact approved asset before reading IAM authorization details.
- Hardened the existing Microsoft Entra ID connector to verify the active Azure CLI tenant from structured account metadata before Graph directory reads; only minimal tenant/subscription/environment metadata is included in provenance.
- Hardened the existing GCP IAM connector to describe the exact approved project and require an exact project ID and ACTIVE lifecycle state before reading IAM policy.
- Connector results now include provider identity, read-only operation, evidence SHA-256 and `credentials_persisted: false` provenance. Existing R10 authorization, independent reviewer permission, named operator and exact confirmation requirements remain mandatory.
- Advanced autonomous acceptance profile to `r17.autonomous_infrastructure_assessment:v6`, revision 6. Existing v5 acceptances require a fresh preview and explicit acceptance.
- Added `tests/test_cloud_connectors_r1722.py`, `docs/R17_22_LIVE_CLOUD_CONNECTORS.md`, and `CHANGELOG_R17_22.md`.

### R17.22 verification
- Focused regression batch: **52 passed, 8 warnings** in 19.85 seconds (`test_cloud_connectors_r1722`, R17.21 trusted artifacts, R17.19 evidence validation, R17.2 unified execution, scope regression). Warnings are existing FastAPI `on_event` lifecycle deprecations.
- Live AWS/Azure/GCP provider calls were not run in this environment; real account/tenant connectivity and permissions remain unverified.
- No database schema migration. Full suite, frontend build/E2E, Windows-native runtime and independent security review remain outstanding.

### R17.22 explicit limitations
- These are hardened official-CLI-backed read-only identity connectors, not new provider SDK integrations.
- AWS `SimulatePrincipalPolicy`, Azure effective role evaluation and GCP effective IAM analysis are not implemented; policy inventory is not proof of effective access.
- No live database connector, container registry digest/attestation retrieval, or advisory feed refresh is implemented.
- No cloud configuration is modified. No exploit execution, credential guessing, persistence, stealth, lateral movement or data extraction is added.
- Production remains NO-GO pending live isolated provider tests, database/registry connectors, frontend and Windows validation, full CI and independent security review.

### Exact next actions
1. Add provider-native effective-permission analysis (AWS IAM simulation and equivalent safe Azure/GCP policy evaluation) with exact principal/resource allowlists and read-only permission checks.
2. Add least-privilege database connectors using explicit secret references, TLS and fixed metadata-only queries; never store plaintext credentials in asset attributes.
3. Add container registry digest retrieval and signed SBOM attestation verification without pulling or executing image layers unnecessarily.
4. Add advisory feed refresh with signed feed verification, key rotation/revocation and freshness controls.
5. Run live isolated AWS/Azure/GCP connector tests, frontend build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before production GO.

---

## Current milestone: R17.21 DEV1 — Trusted Artifact Provenance and Offline Advisory Correlation

**Version:** `17.21.0-dev1`  
**Source baseline:** cumulative R17.20 DEV1 source, continued in place; all prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend evaluation only; NO-GO for production certification.**

### R17.21 completed implementations — 2026-12-03
- Added `backend/app/trusted_artifacts_r1721.py` with Ed25519 signature verification over canonical JSON, explicit trust anchors, bounded signed SBOM/advisory documents, exact-PURL advisory correlation and conservative numeric dotted-version ranges.
- Integrated signed SBOM/advisory analysis into the existing per-asset R17.20 artifact analysis stage. A separate container image SBOM can be provenance-verified when its own signature and trust anchor are supplied.
- Added cloud IAM snapshot structural binding to exact registered provider/account identifiers, read-only mode, collection timestamp and identity reference. This is not a live provider connector or effective-permission simulation.
- Advanced autonomous assessment profile from v4 to v5 and profile revision 5. Existing acceptance digests are invalid; a fresh preview and explicit acceptance are required.
- Added `tests/test_trusted_artifacts_r1721.py`, `docs/R17_21_TRUSTED_ARTIFACTS.md`, and `CHANGELOG_R17_21.md`.
- No schema migration; schema remains 23.

### R17.21 verification
- Trusted-artifact tests + R17.19 evidence validation + R17.2 unified execution + scope regression: **44 passed** in one run (20.53 seconds).
- `python -m compileall -q backend tests`: PASS. `bash -n install.sh`: PASS. ZIP integrity and SHA-256: PASS.
- FastAPI `on_event` deprecation warnings remain.
- No live cloud provider, database, container registry, advisory service or external target was contacted.

### R17.21 explicit limitations
- Signed artifacts are verified against operator-configured public keys; key custody, rotation and revocation are operational responsibilities.
- Advisory matching is offline and exact-PURL. Only numeric dotted versions are compared; unsupported version schemes remain unresolved. Candidate matches are not confirmed vulnerabilities.
- Cloud IAM analysis validates snapshot binding only; no live AWS/Azure/GCP connector or effective-permission simulation is implemented.
- Database posture remains supplied evidence; no live least-privilege database connector is implemented.
- Container image SBOMs must be supplied; no registry pull or SBOM generation is implemented.
- Frontend lockfile/build/E2E, Windows-native validation and independent security review remain outstanding.

### Exact next actions
1. Implement provider-native, read-only AWS/Azure/GCP identity connectors with exact tenant/account binding, token scope checks, request provenance and native policy simulation.
2. Implement least-privilege database connectors with explicit connection references, secret-safe credential handling, TLS enforcement and per-operation authorization revalidation.
3. Add registry connectors that fetch immutable image digests and verify signed SBOM attestations without executing image content.
4. Add signed advisory feed refresh, trust-key rotation/revocation and feed freshness controls.
5. Restore/pin frontend lockfile, run frontend build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before production GO.

---

## Current milestone: R17.20 DEV1 — Registered Artifact Posture Analysis

**Version:** `17.20.0-dev1`  
**Source baseline:** cumulative R17.19 DEV1 archive, continued in place; all prior source files preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.20 completed implementations — 2026-12-03
- Added `backend/app/posture_artifacts_r1720.py`: bounded structured SBOM component review, IAM wildcard action/resource/principal pattern detection, and database posture boolean checks.
- Integrated analysis into the per-asset autonomous assessment coordinator. It reads only the registered asset's structured `attributes`; it does not open arbitrary paths, execute supplied commands, authenticate to databases, or call cloud providers.
- CVE identifiers are treated as supplied references requiring external advisory and version-range verification; no CVE feed lookup or exploitability claim is made.
- IAM wildcard findings are contextual-review observations, not effective-permission simulation.
- Database checks cover only supplied `require_ssl`, `remote_admin`, `public_bind`, and `audit_logging` booleans. Secret-like values are not copied into observations.
- Upgraded acceptance profile from `r17.autonomous_infrastructure_assessment:v3` to `:v4` and profile revision 4. Existing v3 acceptances are invalid; fresh preview and explicit acceptance are required.
- Added `docs/R17_20_REGISTERED_ARTIFACT_POSTURE.md`, `CHANGELOG_R17_20.md`, and `tests/test_posture_artifacts_r1720.py`.
- No schema migration; schema remains 23.

### R17.20 verification
- Focused R17.20 + R17.17/R17.18/R17.19 coordinator/evidence batch: **24 passed**.
- Unified job engine + scope + R17.19 evidence + R17.20 artifact batch: **24 passed**.
- Total: **48 passing test executions across two separate batches** (some tests overlap; not a unique-test count).
- `python -m compileall -q backend tests`: PASS.
- FastAPI `on_event` deprecation warnings remain in the coordinator test batch.
- Full `pytest -q` was attempted but exceeded the 120-second execution limit after reaching approximately 60% progress; it did not produce a final suite result. No full-suite pass is claimed.
- Frontend build/E2E, Windows-native runtime, live database/cloud connectors, provider IAM effective-permission simulation, container registry scans, and independent security review remain unverified/not implemented.

### R17.20 explicit limitations
- SBOM analysis only reports CVE IDs already present in supplied structured component evidence; no advisory feed, affected-version range, reachability, or exploitability validation.
- IAM checks are static pattern flags only; no cloud API calls or effective-permission simulation.
- Database checks are supplied metadata booleans only; no database login, SQL audit, or remote configuration check.
- No container image pull/build/SBOM generation or registry integration.
- No active exploit chain, credential attempts, persistence, stealth/evasion, lateral movement, destructive testing, or data extraction.
- Outputs are posture observations; `confirmed_vulnerabilities` remains zero.

### Exact next actions
1. Add signed/provenance-checked SBOM ingestion and a pinned, updateable vulnerability advisory database with package/version range matching.
2. Add separately permissioned read-only cloud IAM connectors and policy simulation against exact registered tenant/account IDs.
3. Add database-specific configuration adapters using least-privilege read-only roles and explicit connection references, with secret-safe storage and per-operation revalidation.
4. Add container registry/image SBOM collection and CVE matching from verified artifacts.
5. Resolve missing pinned frontend lockfile, run frontend build/browser E2E, Windows validation, clean install/upgrade/rollback and independent security review before production GO.

---

## Current milestone: R17.19 DEV1 — Controlled Vulnerability Evidence Validation

**Version:** `17.19.0-dev1`  
**Source baseline:** cumulative R17.18 DEV1 source, continued in place; prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification.**

### R17.19 completed implementations — 2026-12-02
- Added `backend/app/vulnerability_validation_r1719.py`, a deterministic exact-asset evidence reproducibility engine.
- Added unified adapter `r17.19.evidence_validation`; the R17.18 per-asset coordinator invokes it after the existing asset-specific read-only modules.
- Correlates fresh R17.16 web/API observations with exact-asset R7 web findings, R10 identity findings, R8 infrastructure observations/services and R6 general findings.
- Produces three explicit statuses: `signal_reproduced`, `not_reproduced_in_this_run`, and `specialist_validation_required`. These statuses do not confirm vulnerability or impact.
- Adds SHA-256 integrity hashes to each candidate assessment and reports open services as exposure observations only.
- No R6/R7/R10 finding lifecycle mutation and no automatic `Confirmed` status.
- Upgraded autonomous profile to `r17.autonomous_infrastructure_assessment:v3`; previous v2 acceptances are invalid and a fresh preview and exact acceptance are required.
- Added `/api/r17.19/catalog`, `/preview`, `/run`, `/report`; R17.17/R17.18 compatibility routes remain.
- Added `tests/test_vulnerability_validation_r1719.py`, `docs/R17_19_CONTROLLED_EVIDENCE_VALIDATION.md`, `CHANGELOG_R17_19.md`, `R17_19_DEV1_MANIFEST.md` and `R17_19_TEST_REPORT.md`.

### R17.19 verification
- R17.19/coordinator/web regression batch: **31 passed**.
- R17.2 unified execution: **26 passed**.
- R17 security boundary: **31 passed**.
- R8 infrastructure + R17.5 infrastructure + R10 identity: **42 passed**.
- Total: **130 passing test executions across four separate batches**, not one monolithic run.
- `python -m compileall -q backend tests`: PASS.
- `bash -n install.sh`: PASS.
- An initial combined regression invocation timed out; its component suites were rerun separately and passed.
- Existing FastAPI `on_event` deprecation warnings remain.
- Deployment doctor remains NOT READY because `frontend/package-lock.json` is missing; frontend build/E2E and Windows-native runtime are unverified.
- No live external target, cloud tenant, directory service, database or radio device was contacted.

### R17.19 explicit limitations
- This is controlled evidence reproducibility, not exploit execution or proof-of-impact.
- A reproduced signal is not a confirmed vulnerability; a signal not reproduced in one run is not a false-positive determination.
- Unknown or specialized findings require a dedicated validator and remain `specialist_validation_required`.
- Database logins, live identity-provider checks, cloud/Kubernetes IAM effective-permission analysis, container image SBOM/CVE analysis, wireless/Bluetooth active checks and IoT protocol validation remain incomplete or separately permission-gated.
- No credential attempts, authentication bypass, exploit payloads, persistence, stealth/evasion, lateral movement, destructive testing or data extraction.

### Exact next actions
1. Add least-privilege, separately permissioned read-only database and identity provider connectors with exact endpoint/tenant binding and per-operation authorization checks.
2. Add container image SBOM/CVE correlation and effective cloud/Kubernetes IAM policy evaluation from verified local artifacts or read-only provider APIs.
3. Design dedicated lab-only validators for additional vulnerability classes using test accounts/canary evidence and explicit impact limits.
4. Resolve the missing pinned frontend lockfile, run TypeScript/Vite build and browser E2E.
5. Run clean install/upgrade/rollback, Windows-host validation and independent security review before production GO.

---


## Current milestone: R17.18 DEV1 — Autonomous Infrastructure Evidence Correlation

**Version:** `17.18.0-dev1`  
**Source baseline:** cumulative R17.17 DEV1 source, continued in place; prior milestones preserved.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO for controlled backend/API evaluation only; NO-GO for production certification or universal autonomous exploitation.**

### R17.18 completed implementations — 2026-12-02
- Revised autonomous assessment profile to `r17.autonomous_infrastructure_assessment:v2`; acceptance digest binds the expanded per-asset module set. Existing R17.17 acceptance digests are invalidated and a fresh preview/acceptance is required.
- Added exact-asset database evidence snapshot: R8 database profiles, R8 service observations, R8 infrastructure observations and R6 findings. Database child assets may correlate their explicitly registered parent profile. No database connection/login or credentials are used.
- Added exact-asset identity evidence snapshot: R10 principals, groups, resources, edges and identity findings. No live directory/cloud provider query is issued by this snapshot.
- Added local host posture for `windows_host` assets only when the registered identifier exactly matches the local SENTINEL hostname/FQDN; reuses the existing R8 Linux/Windows local audit.
- Added local-only Docker/Podman inventory for `container` assets only when exact host and runtime metadata match the SENTINEL machine.
- Added `/api/r17.18/catalog`, `/preview`, `/run`, `/report` route aliases while preserving `/api/r17.17/*` compatibility routes. Catalogue, acceptance and report identify R17.18.
- Fixed an R17.2 terminal-state race: dead-letter record is now persisted before publishing `failed`/`timed_out`, so observers cannot see terminal status before its dead-letter record exists.
- Added `backend/app/autonomous_assessment_r1717.py` profile-v2 asset mapping, R17.18 database/identity adapters in `backend/app/unified_execution.py`, `tests/test_autonomous_assessment_r1718.py`, `docs/R17_18_AUTONOMOUS_EVIDENCE_CORRELATION.md`, and `CHANGELOG_R17_18.md`.
- No database migration; schema remains 23.

### R17.18 verification
- Targeted regression suites: **98 passed, 0 failed** across R17.18/R17.17 coordinator, R17.16 active validation, R17.2 unified execution, R10 identity, R8/R17.5 infrastructure and R8 API tests.
- `python -m compileall -q backend tests`: **PASS**.
- The first combined run exposed a pre-existing R17.2 ordering race in the dead-letter test. Isolated reproduction confirmed it; after fixing write ordering, the test passed and the final combined 98-test run passed.
- FastAPI `on_event` deprecation warnings remain.
- No live third-party targets, external cloud tenants, directory services, databases, wireless devices or Bluetooth devices were contacted. New database/identity snapshot tests use temporary SQLite and test records.
- Frontend build remains **unverified**: `frontend/package-lock.json` is absent; do not bypass the pinned dependency installation gate. Browser E2E and Windows-native runtime remain unverified.

### R17.18 explicit limitations
- Database support is metadata/evidence correlation only; no database login, SQL audit or active database vulnerability validation.
- Identity/directory support is evidence correlation only; live R10 provider connectors still require their own reviewer-approved exact permission and operator confirmation.
- Windows/Linux host posture is local-only and requires exact local hostname match; remote host audit is not implemented.
- Container inventory is local-only; container image CVE analysis is not implemented.
- Cloud/Kubernetes IAM effective-permission evaluation, wireless/Bluetooth active testing, IoT protocol testing, exploit chains, controlled proof-of-impact and universal autonomous exploitation remain incomplete.
- R17.18 does not perform credential attempts, persistence, stealth/evasion, destructive changes or unrelated data extraction.

### Exact next actions
1. Resolve the missing pinned frontend lockfile and run the TypeScript/Vite production build plus browser E2E.
2. Implement separate permissioned database and identity connectors with least-privilege read-only roles, exact endpoint/tenant binding, secret-safe credential references and per-operation approval/expiry checks.
3. Add container image SBOM/CVE correlation and effective cloud/Kubernetes IAM policy evaluation using verified local artifacts and read-only provider APIs.
4. Extend controlled validation only in dedicated approved lab/test-account workflows with canary evidence and strict impact bounds.
5. Run clean install/upgrade/rollback, Windows host validation, isolated lab end-to-end assessment and independent security review before production GO.

---


## Current milestone: R17.17 DEV1 — Autonomous Infrastructure Orchestration

**Version:** `17.17.0-dev1`  
**Source baseline:** cumulative R17.16 DEV2 controlled-beta source; preserved without restarting or removing prior milestones.  
**Database schema:** 23 (no migration).  
**Release decision:** **GO — controlled backend/API beta remains valid. R17.17 is DEV1 and is not a production-certified universal autonomous penetration-testing release.**

> Continuation rule: preserve the cumulative R3–R17.17 source. Read this checkpoint and inspect source before changes. Do not claim unrestricted exploitation or production readiness without implemented capabilities and verification.

## R17.17 DEV1 completed implementations — 2026-12-01

### Autonomous multi-infrastructure orchestration
- Added `backend/app/autonomous_assessment_r1717.py` with deterministic asset-specific planning, fixed TCP/UDP profiles, 20-asset cap, and acceptance digest bound to project ID, authorization SHA-256, scope, exclusions, full registered asset IDs/types/identifiers and asset attributes.
- Added `r17.autonomous_infrastructure_assessment` to the R17.2 unified execution engine. It runs one job per registered in-scope asset and selects existing typed adapters by asset type: project asset/finding/service snapshots; DNS; bounded TCP connect observations; conditional TLS chain verification; conditional R17.16 read-only HTTP/API discovery; bounded UDP metadata; local Linux/Windows host posture and local-only Docker/Podman inventory; explicitly configured AWS/Azure/GCP and Kubernetes read-only inventory; or approved wireless inventory snapshots.
- Revalidates approved authorization, expiry, current in-scope asset inventory, asset attributes, scope/exclusions, exact acceptance digest and immutable operator acceptance before every nested adapter. R17.2 independently revalidates reviewer approval and job policy at every checkpoint.
- Added `GET /api/r17.17/catalog`, `GET /api/r17.17/projects/{id}/preview`, `POST /api/r17.17/projects/{id}/run`, and `GET /api/r17.17/projects/{id}/report`.
- R17.17 acceptance also records the corresponding R17.16 v2 web-profile acceptance, allowing the existing web/API adapter to validate the same accepted engagement.
- Added `frontend/src/AutonomousAssessmentR1717.tsx` and **Autonomous Infrastructure** navigation/workspace.
- Added `docs/R17_17_AUTONOMOUS_INFRASTRUCTURE.md`, `CHANGELOG_R17_17.md`, and `tests/test_autonomous_assessment_r1717.py`.
- No DB schema migration; schema remains 23.

### Explicit limits (not implemented)
- R17.17 orchestrates existing bounded read-only adapters; it is not a universal exploit engine and does not autonomously compromise arbitrary machines.
- No exploit payloads, authentication bypass, credential guessing/theft, persistence, stealth/evasion, destructive testing or unrelated data extraction.
- Wireless/Bluetooth are inventory-only in this coordinator; no pairing, connection, capture or radio transmission is started.
- Cloud/Kubernetes checks require explicit provider/account/project/context attributes and a valid existing local CLI identity.
- Docker/Podman inventory is local-only and requires exact hostname match.
- Deep code, database, directory, identity and application authorization testing still requires their dedicated source evidence or connection references and separate approved validation workflows.
- A completed module indicates execution, not vulnerability. Confirmed exploit count is zero unless independently established by a separate approved validation workflow.

### R17.17 verification performed
- Final R17.17 planner/coordinator/API registration suite: **6 passed** after the local host posture addition.
- R17.17 + R17.16 active validation + R17.2 unified execution batch: **47 passed** (includes the six R17.17 tests at the earlier integration checkpoint).
- Security boundary + R17.4 orchestration + R17.5 infrastructure + scope + tool registry: **75 passed**.
- R4 migrations/API + platform + probe + process runner + vulnerability R6 + web R7 + recon R5: **76 passed**.
- Job engine + privileged broker + R8 API + wireless R9 + identity R10 + code security R12 + purple forensics R13: **90 passed**.
- R17.12–R17.15 AI runtime/orchestration/workflows/catalogue + R14 local AI + R17.7 analyst: **71 passed**, plus **5 subtests passed**.
- R15 reporting + R16 automation/API + R17.9 deployment + operational tool registry + R17.6 wireless reverse: **105 passed**.
- Across the six completed regression batches before the final R17.17-only rerun: **464 passing test executions** (separate invocations; not a single monolithic run). The latest R17.17-only rerun passed **6/6** after the last backend change.
- A combined R17.17/R17.16/R17.2/security-boundary invocation timed out after partial progress; no result is claimed for that combined invocation. Its constituent suites passed in the isolated batches above.
- `python -m compileall -q backend tests`: **PASS**.
- `bash -n install.sh`: **PASS**.
- Deployment doctor with `--root . --require-frontend-build`: **NOT READY** solely because `frontend/package-lock.json` is missing. `frontend/package.json` is present, and Node 22.16.0/npm 10.9.2 are available in this build environment.
- Generating the frontend lockfile/install dependencies exceeded the 120-second execution limit; `npm ci` cannot proceed without the lockfile. Frontend production build and browser E2E remain unverified.
- R17.17 orchestration tests use mocked nested adapters and temporary SQLite; no external target was contacted.
- Existing FastAPI `on_event` deprecation warnings remain.

### Next actions
1. Generate/review a complete pinned `frontend/package-lock.json`, run `npm ci` and `npm run build`, then verify deploy doctor.
2. Add and test explicit adapters for missing infrastructure coverage (Linux/Windows host posture, source/SBOM, databases, identity/directory, message brokers and IoT protocols) with exact connection references and read-only privileges.
3. Build controlled vulnerability validation workflows for approved lab/test accounts and canary records; keep exploit validation separate from inventory orchestration and require proof-of-impact policy checks.
4. Integrate wireless/Bluetooth inventory into explicit per-device authorization and passive assessment workflows; do not initiate device connections automatically.
5. Run clean Kali/Debian install/upgrade/rollback/backup/restore tests, full CI suite, isolated lab end-to-end assessment and independent security review before production GO.

---

## R17.16 DEV2 release-gate update — 2026-12-01

### Decision
- **GO for controlled backend/API beta evaluation only**, with test or explicitly authorized assets, an independent reviewer, exact scope, and the existing authorization/acceptance controls. This is not a production certification.
- **NO-GO for the standard end-user installer, full frontend release, public/general availability, or production deployment.** The installer intentionally refuses an unpinned frontend dependency install because `frontend/package-lock.json` is absent. Do not bypass this gate or replace `npm ci` with an unpinned install.

### Verification performed in this gate
- `tests/test_active_validation_r1716.py`: **15 passed**.
- `tests/test_unified_execution_r172.py`: **26 passed**.
- `tests/test_r17_security_boundary.py`: **31 passed**.
- `tests/test_assessment_orchestration_r174.py`: **10 passed**.
- Migration/scope/tool-registry/platform/probe/process-runner batch: **38 passed**.
- R17.12–R17.15 AI runtime/catalogue/orchestration/workflow batch: **28 passed, 5 subtests passed**.
- R17.5 infrastructure + R17.7 analyst + R17.8 worker + R17.9 deployment batch: **58 passed**.
- Total across these isolated completed runs: **206 passed**, plus **5 subtests**. These were separate invocations, not one complete monolithic suite.
- Backend API health smoke test: **HTTP 200 / status=ok** using the test-mode harness and temporary database. This does not validate production service privileges or systemd deployment.
- `python -m compileall -q backend tests`: **PASS**.
- `bash -n install.sh`: **PASS**.

### Outstanding release blockers
- `packaging/deploy_doctor.py --require-frontend-build`: **FAIL / not ready**, specifically because `frontend/package-lock.json` is missing.
- `npm install --ignore-scripts --no-audit --no-fund` did not complete within the 120-second environment limit; no `node_modules`, lockfile, or frontend build was produced.
- Full `PYTHONPATH=. pytest -q` exceeded the 120-second execution limit after more than 300 passing test dots; it did not complete. A combined targeted run also encountered a transient failure before timing out; all constituent suites listed above passed when rerun independently.
- `python -m pip check` reports an environment-level conflict: preinstalled `moviepy 2.2.1` requires `pillow<12`, while the shared runner has `pillow 12.3.0`. This is not one of SENTINEL's pinned backend requirements, but the environment is not dependency-clean.
- No live external target was contacted; R17.16 HTTP execution tests use mocked transport. No independent security review, live target acceptance, full installer execution, frontend browser E2E, or production service test was performed.
- Existing FastAPI `on_event` deprecation warnings remain.

### Exact next actions to reach full release GO
1. Generate and review a complete `frontend/package-lock.json` using the pinned `frontend/package.json` dependencies.
2. Run `npm ci` and `npm run build`; verify emitted `frontend/dist` assets.
3. Run deploy doctor with `--require-frontend-build`, then test install/upgrade/rollback/backup/restore on a clean Kali/Debian amd64 host as an unprivileged service.
4. Complete the full test suite in CI with no timeout and resolve any nondeterministic failures.
5. Run an isolated authorized lab assessment end-to-end and obtain an independent security review.
6. Only then change the full installer/production release decision to GO.


## R17.16 DEV1 completed implementations (historical baseline)

### Active authorized web validation foundation
- Added `backend/app/active_validation_r1716.py` with exact-target URL normalization, HTTP observation evaluation, authorization/scope acceptance digesting and disclosure report synthesis.
- Added registered execution adapter `r17.active_web_baseline` in `backend/app/unified_execution.py`. It performs one real GET request to the root of one exact in-scope registered web/domain/subdomain/host asset using the existing R7 pinned HTTP transport. It follows no redirects and sends no exploit payload, credentials or mutating request.
- Observes HSTS, CSP, X-Content-Type-Options, Referrer-Policy and server/technology banners. Missing headers and banners remain observations; confirmed exploit count remains zero.
- Added API: `GET /api/r17.16/catalog`, `GET /api/r17.16/projects/{id}/web-validation/preview`, `POST /api/r17.16/projects/{id}/web-validation`, and `GET /api/r17.16/projects/{id}/disclosure-report`.
- Preview shows authorization hash, exact scope, all registered authorized in-scope assets, web targets and the exact acceptance phrase. User acceptance is bound to a digest of project ID, authorization SHA-256, project scope, exclusions, selected protocol and full authorized asset-ID inventory. Acceptance is written to the existing append-only audit chain.
- Every generated job continues to require independent R17.2 reviewer approval. The adapter revalidates project authorization, approval, asset membership, scope and acceptance digest before the request.
- Added `frontend/src/AutonomousOperationsR1716.tsx` and navigation entry for project selection, scope preview, exact acceptance, job monitoring and JSON disclosure report export.
- Disclosure report waits until every included job is terminal, includes completed observations and failed/blocked counts, is hashed, and explicitly requires human review before disclosure.
- No schema migration; database remains schema 23.

### R17.16 files
Created:
- `backend/app/active_validation_r1716.py`
- `tests/test_active_validation_r1716.py`
- `frontend/src/AutonomousOperationsR1716.tsx`
- `docs/R17_16_AUTONOMOUS_OPERATIONS.md`
- `CHANGELOG_R17_16.md`

Modified:
- `backend/app/main.py`
- `backend/app/unified_execution.py`
- `frontend/src/App.tsx`
- `frontend/src/style.css`
- `BUILD_STATUS.md`

### R17.16 verification
- R17.16 unit + mocked active execution tests: **13 passed, 0 failed**.
- Combined R17.16 + R17.2 + R17.12–R17.15 regression batch: **67 passed, 0 failed** on the final combined run.
- R17.4 assessment orchestration (10) + R17.5 infrastructure (21) + R17 security-boundary (31): **62 passed, 0 failed** across three isolated runs.
- Python compile checks passed for changed backend modules and tests.
- All four R17.16 API routes and the active adapter were confirmed registered.
- Frontend build not run: `frontend/node_modules` is absent in this environment.
- No live external target was contacted; the adapter's HTTP transport was mocked in tests.
- A combined invocation of the three security suites timed out after partial progress; isolated reruns then passed 10/10, 21/21 and 31/31. No test failure remained in the isolated final runs.

### R17.16 limitations / next work
- This is the first active-validation slice, not the completed autonomous offensive platform. It currently performs one non-mutating HTTP baseline GET per registered web asset.
- No automated PDF content extraction or cryptographic signature verification; the existing independent reviewer must manually verify issuer, signature, client authority, scope and validity.
- No automated vulnerability intelligence correlation or exploit research pipeline yet.
- No active SQL injection, XSS, SSRF, authentication/authorization bypass, exploit-chain validation, database proof, broad network service PoCs, Wi-Fi or Bluetooth offensive testing has been added in R17.16.
- No frontend TypeScript/Vite build, browser E2E, live target acceptance, independent security review or production certification.
- Release remains **NO-GO / NOT CERTIFIED**.


## R17.16 DEV2 completed implementations (current)

### Active read-only web/API discovery expansion
- Expanded `r17.active_web_baseline` from one root GET to a fixed maximum of eight requests per exact registered web asset: root GET, one OPTIONS CORS preflight, and GET requests to `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/openapi.json`, `/swagger.json` and `/api-docs`.
- Added CORS Origin-reflection observation using `https://sentinel.invalid`. Reflection with credential permission is classified as a suspected signal, never a confirmed vulnerability.
- Added public-resource classification for 2xx, 401/403, 404 and redirect responses. Redirects are never followed; no response body from discovered docs is promoted into the report as proof of access.
- Every individual request revalidates current authorization approval and expiry, exact scope, exclusions, full authorized asset inventory, operator acceptance and the acceptance digest before making the request.
- Existing R7 transport continues exact-host validation, DNS pinning, prohibited-address rejection, no redirects, per-host request pacing and redaction of sensitive HTTP history.
- Acceptance profile changed from `r17.active_web_baseline:v1` to `:v2`; prior DEV1 acceptance cannot authorize the expanded probe profile and operators must preview and accept again.
- Frontend workspace and API catalog/preview now show the eight-request maximum and fixed path list.
- No database migration; schema remains 23.

### R17.16 DEV2 files changed
- Modified: `backend/app/active_validation_r1716.py`, `backend/app/unified_execution.py`, `backend/app/main.py`, `tests/test_active_validation_r1716.py`, `frontend/src/AutonomousOperationsR1716.tsx`, `docs/R17_16_AUTONOMOUS_OPERATIONS.md`, `CHANGELOG_R17_16.md`, `BUILD_STATUS.md`.

### R17.16 DEV2 verification
- R17.16 targeted tests: **15 passed, 0 failed**.
- Combined R17.16 + R17.2 + R17.12–R17.15 regression batch: **69 passed, 0 failed** (5 subtests passed).
- R17.4 assessment orchestration: **10 passed**.
- R17.5 infrastructure: **21 passed**.
- R17 security-boundary suite: **31 passed** on isolated verbose rerun. An earlier sequential batch timed out during this suite; isolated rerun completed successfully.
- Python compilation passed for changed backend modules and tests.
- Frontend build remains unverified because `frontend/node_modules` is absent.
- HTTP adapter was exercised with a mocked transport; no live third-party target was contacted.
- Existing FastAPI `on_event` deprecation warnings remain.

### R17.16 DEV2 limitations
- This is still read-only active web/API discovery, not an exploit engine. It does not perform SQL injection, XSS execution, SSRF callbacks, authentication or authorization bypass, exploit chains, database proof, broad network service PoCs, Wi-Fi or Bluetooth testing.
- It does not parse PDF content or cryptographically verify authorization signatures; independent human authorization review remains required.
- CORS and public-documentation signals are leads requiring manual validation, not confirmed vulnerabilities.
- No live target acceptance, frontend build, independent security review or production certification has been completed.
- Release remains **NO-GO / NOT CERTIFIED**.

## R17.15 completed implementations

### Digest-pinned local Ollama intelligence
- Added `backend/app/ai_agent_runtime_r1715.py` and optional specialist annotations using a dedicated local-only Ollama provider.
- Separate environment configuration: `SENTINEL_AGENT_LLM_ENABLED`, `SENTINEL_AGENT_OLLAMA_URL`, `SENTINEL_AGENT_OLLAMA_MODEL`, `SENTINEL_AGENT_OLLAMA_DIGEST`.
- Endpoint is restricted to plain HTTP, literal loopback IP, standard port 11434, no redirects and `trust_env=False`; DNS and remote endpoints are rejected.
- Before every model annotation, `/api/tags` is checked for exact model name and exact 64-character SHA-256 digest. No unpinned model is accepted.
- Prompts contain only bounded, recursively sanitized finding metadata and deterministic result summaries; secrets are redacted. Raw evidence files/content and session credentials are not sent.
- Requests use no tools/function calling, non-streaming JSON output, temperature zero, a bounded token budget, 25-second timeout and 64 KiB response limit. Strict output schema is validated. Model output is advisory only and cannot modify findings, invoke tools, execute commands or contact targets.
- Deterministic workers remain the fallback when the model is disabled, unconfigured or unavailable; fallback status/error class is recorded in task output.

### Disposable specialist workers
- R17.14 deterministic specialists now run in one-shot Python subprocesses, not in the API process.
- Worker uses fixed task registry, JSON stdin/stdout, Python isolated/no-site mode, minimal environment, temporary working directory, bounded input/output and timeout. It does not inherit application secrets or Ollama settings.
- POSIX best-effort hardening: CPU 5s, address space 512 MiB, file size 0, 16 file descriptors, restrictive umask, `PR_SET_NO_NEW_PRIVS`, and drop root to `nobody` when available.
- The runtime reports that network namespace isolation is **false**. This is a resource-limited process boundary, not a hardened network sandbox. POSIX limits/privilege drop are not applied on Windows. No arbitrary code, shell, browser, MCP or exploit interface is provided to the workers.

### API additions
- `GET /api/r17.15/agents/runtime` — reports configured provider and actual worker isolation limits.
- `POST /api/r17.15/agents/provider/check` — authenticated pinned-model identity verification; returns conflict if not configured and fails closed on digest mismatch.
- Existing R17.14 APIs, reviewer approval, authorization revalidation, event hash chain and memory remain unchanged. No DB migration.

### R17.15 files
Created:
- `backend/app/ai_agent_runtime_r1715.py`
- `tests/test_ai_agent_runtime_r1715.py`
- `docs/R17_15_LOCAL_AI_AND_WORKERS.md`
- `CHANGELOG_R17_15.md`
- `R17_15_DEV1_MANIFEST.md`
- `config/agent-ollama.env.example`

Modified:
- `backend/app/main.py`
- `tests/test_ai_orchestration_r1714.py`
- `BUILD_STATUS.md`

### R17.15 verification
- Runtime + orchestration + R17.13 workflows + R17.12 catalogue + R4 API: **40 passed, 0 failed**.
- R17.2 unified execution suite: **26 passed, 0 failed** on the final standalone rerun. An earlier mixed batch had a transient timeout in `test_output_overflow_fails_job`; the clean rerun passed.
- R17.7 analyst: **17 passed, 0 failed**.
- Process runner: **6 passed, 0 failed** on a standalone rerun.
- Scope tests: **6 passed, 0 failed**.
- R17.9 deployment: **12 passed, 0 failed** when rerun separately.
- Python compile checks passed.
- Mocked Ollama tests verify exact digest pinning, JSON schema, endpoint restrictions, bounded prompt and redaction.

### R17.15 limitations / not verified
- No Ollama binary or service is available in the build environment (`127.0.0.1:11434` connection refused). Live model inference and model-specific quality/acceptance are **not tested**.
- Windows subprocess execution has not been live-tested on the user's host.
- Process isolation is not a network namespace or hardened VM/container sandbox. No claim of egress isolation is made.
- No frontend agent dashboard was added.
- A combined local-AI/reporting/automation batch timed out late in execution; no full-suite pass is claimed from that invocation.
- No independent security review or production certification.

## 1. Current source baseline

- R17.14 DEV1 archive was materialized from the user's Library and extracted as the cumulative source baseline for this milestone.
- R17.15 changes are additive; no earlier milestones or source modules were removed.
- No Git metadata is present. Preserve the cumulative ZIP baseline and detached checksum.

## 2. R17.14 completed implementations

### COO and specialist orchestration
- Added `backend/app/ai_orchestration_r1714.py`.
- Added AI COO plan generation and eight fixed specialist tasks:
  - Recon Analyst — registered asset inventory and recorded relationships only.
  - Web/API Analyst — existing web/API finding metadata.
  - Code Security Researcher — existing code, dependency and secret finding metadata.
  - Cloud Posture Analyst — existing cloud/identity finding metadata.
  - Attack-Path Analyst — reuses R17.13 evidence graph; no verified paths inferred.
  - Finding Validator — reuses R17.13 assurance; no finding status changes.
  - Remediation Advisor — defensive recommendations based on existing finding metadata.
  - Report Synthesizer — draft summary with explicit human-review requirement.
- Tasks are bounded, sequential, deterministic Python workers. They do not invoke shell, network, MCP, browser, external providers, exploit tools or arbitrary code.
- The R17.12 catalogue now includes the COO and an R17.14 capability group.

### Review-gated lifecycle and API
- `GET /api/r17.14/agents/catalog`
- `POST /api/r17.14/projects/{project_id}/ai/agents/runs` — creates a plan and eight queued tasks; does not execute them.
- `POST /api/r17.14/projects/{project_id}/ai/agents/runs/{run_id}/review` — reviewer account or reviewer project member approves/rejects; reviewer must differ from requester; one decision per run.
- `POST /api/r17.14/projects/{project_id}/ai/agents/runs/{run_id}/execute` — only approved runs execute; owner/operator required.
- `GET /api/r17.14/projects/{project_id}/ai/agents/runs/{run_id}` — run, task, result, memory and event detail.
- `GET /api/r17.14/projects/{project_id}/ai/agents/memory` — project-scoped memory summaries.
- Existing session, project membership, approved authorization and expiry checks are enforced. Authorization is revalidated before every specialist task; policy failure blocks remaining queued tasks and records the partial/failed run state.

### Persistent memory and audit
- Migration 23 adds `r1714_agent_runs`, `r1714_agent_tasks`, `r1714_agent_reviews`, `r1714_agent_events` and `r1714_agent_memory`.
- Memory stores compact task/result references, hashes, bounded metrics and timestamps; it does not store raw model transcripts or raw evidence content. Current project records remain the source of truth.
- Agent events, review decisions and memory summaries are protected by append-only database triggers. Agent events are hash-chained; tests verify event sequence, previous hash and digest. Backup restore requires all six R17.14 immutability triggers.
- Backup restore now requires schema 23 and R17.14 tables/triggers and validates the R17.14 event chain in addition to existing audit, R17.2 and R17.4 event chains.

## 3. Files created or modified

Created:
- `backend/app/ai_orchestration_r1714.py`
- `tests/test_ai_orchestration_r1714.py`
- `docs/R17_14_AI_AGENT_ORCHESTRATION.md`
- `CHANGELOG_R17_14.md`
- `R17_14_DEV1_MANIFEST.md`

Modified:
- `backend/app/main.py`
- `backend/app/db.py`
- `backend/app/ai_offensive_catalog_r1712.py`
- `BUILD_STATUS.md`
- schema-version expectations in migration/regression tests

No frontend/package changes or new third-party runtime dependencies. No third-party autonomous agent was installed or launched.

## 4. Tests executed in this R17.14 work session

Passing batches:
1. R17.14 orchestration + R17.12 catalogue + R17.13 workflows + R4 API regression: **33 passed, 0 failed** (includes the R17.14 approval, execution, memory and backup/restore API tests).
2. R4 migration tests: **8 passed, 0 failed**.
3. Unified execution R17.2: one complete run passed **26/26** earlier in the session. The latest complete run had **25 passed and one transient dead-letter retry failure**; that exact test passed when rerun alone. Another combined run showed a timing-sensitive pause/resume assertion, which passed in the latest full run. Treat this suite as timing-sensitive, not a clean final regression result.
4. R17.7 analyst + R17.9 deployment: **29 passed, 0 failed**.
5. Process runner + scope + R17.9 deployment: **24 passed, 0 failed**.
6. Local AI R14 + reporting R15 + automation R16: **68 passed, 0 failed**.
7. Purple/forensics R13: **21 passed, 0 failed** with `SENTINEL_TESTING=1`.
8. Targeted R17 security-boundary tests (reviewer/operator boundary, expired/revoked authorization, cross-project access, API authentication boundary, target scope, admin authorization): **6 passed, 0 failed**.

Additional checks:
- `py_compile` for changed Python modules and new tests: PASS.
- R17.14 API test verified that self-review is rejected, an independent reviewer can approve, rejected runs cannot execute, eight specialists complete, eight memory summaries persist, the 20-event run chain verifies, and schema-23 backup/restore succeeds.
- Backup restore validation accepted a generated R17.14 backup only after checking schema, required tables/triggers and event-chain digests.

## 5. Failures, timeouts and warnings

- A full `tests.test_r17_security_boundary` invocation timed out after partial progress (13 test dots in the final attempt); the six targeted boundary tests listed above passed. Do not claim the complete 30-test security-boundary module passed in this R17.14 session.
- A combined migration/local-AI/reporting/purple-forensics/automation invocation produced eight startup errors in the purple-forensics API class because its tests do not set `SENTINEL_TESTING=1` while this environment runs as root. Purple-forensics passed when rerun separately with `SENTINEL_TESTING=1`; local-AI/reporting/automation passed separately (68/68).
- A combined run of AI workflows/catalogue/R4 API initially exposed hard-coded schema-22 restore checks. Those checks were updated to require schema 23, R17.14 tables/triggers and event-chain validation; the final 33-test batch passed.
- Existing FastAPI `on_event` deprecation warnings remain.
- SQLite ResourceWarnings appeared in one mixed test invocation; migration tests themselves passed.

## 6. R17.14 limitations at that milestone (superseded where R17.15 above says otherwise)

- R17.14 specialist workers are deterministic local Python workers, **not LLM-backed autonomous agents**. No model selection or local Ollama inference is wired into the orchestration lifecycle yet. The earlier R17.13 local Ollama evaluator remains separate and its live model test is still unavailable.
- Tasks execute sequentially in-process. There is **no OS/container-level disposable worker isolation**. The safety boundary is the limited task implementation with no shell/network/MCP/browser/exploit-tool interface; do not describe it as a hardened sandbox.
- No external AI project integration (Shannon, PentAGI, HexStrike AI, BugTraceAI, Atlas, etc.) is installed or launched.
- No live target interaction, discovery scan, exploitation, credential attack, persistence, lateral movement or data extraction is performed by R17.14.
- No frontend dashboard for agent orchestration was added; the lifecycle is API-backed.
- Full frontend production build/browser E2E remains unverified; prior checkpoint recorded npm registry/DNS failure and unavailable dependency cache.
- No independent security review, fuzz campaign or production deployment certification was performed.

## 7. R17.14 next actions (historical checkpoint)

1. Add an explicitly configured local Ollama provider to R17.14 only after pinned model identity, loopback-only transport, bounded prompts/output, redaction, timeout, no-tools mode and live acceptance tests are available. Keep deterministic mode as fallback.
2. Design and implement OS-level isolated disposable workers for any third-party or tool-enabled agents; no Docker socket or host privilege passthrough.
3. Add task-specific approval gates and a reviewer decision on the final synthesized report; current independent review approves the fixed analysis plan before execution.
4. Add frontend UI for run creation, review queue, task progress, memory and report preview.
5. Resolve npm registry/DNS access, produce a reviewed lockfile, run `npm ci`, TypeScript semantic checks, Vite build and browser E2E.
6. Re-run the full security-boundary suite in smaller isolated batches, then repeat the full backend regression suite and commission independent security review before any release decision.

## 8. Release decision

**NO-GO / NOT CERTIFIED.** R17.15 adds optional digest-pinned local Ollama annotations and disposable, resource-limited subprocess workers to the R17.14 specialist team. Live Ollama inference and Windows-host acceptance remain untested; the process boundary is not a hardened network sandbox; no agent dashboard or independent production security review exists.

For current implementation contracts and endpoint details, see `docs/R17_15_LOCAL_AI_AND_WORKERS.md`. For the preceding orchestration milestone, see `docs/R17_14_AI_AGENT_ORCHESTRATION.md`.
