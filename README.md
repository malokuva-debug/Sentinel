# SENTINEL AI — R17.9 DEV1

## Current development milestone — R17.19 DEV1

R17.19 adds exact-asset, read-only evidence reproducibility to the autonomous infrastructure assessment workflow. Candidate signals are classified as reproduced, not reproduced in this run, or requiring specialist validation; findings are never automatically marked confirmed. See `BUILD_STATUS.md`, `R17_19_DEV1_MANIFEST.md`, `R17_19_TEST_REPORT.md` and `docs/R17_19_CONTROLLED_EVIDENCE_VALIDATION.md`. This is a controlled backend/API development build, not production-certified.

## Linux installation and deployment

R17.9 adds a Kali/Debian-family amd64/arm64 dependency-gated installer and lifecycle tooling. Start with `sudo ./install.sh` and select minimal, standard or full. For details, offline bundle layout, systemd/non-systemd service behavior, remote TLS proxy opt-in, repair/backup/restore and data-preserving uninstall, read [`docs/R17_9_INSTALLATION_DEPLOYMENT.md`](docs/R17_9_INSTALLATION_DEPLOYMENT.md).

Production defaults: dedicated non-root `sentinel` account, private generated configuration under `/etc/sentinel-ai/sentinel.env`, persistent data under `/var/lib/sentinel-ai`, and API/UI on `127.0.0.1:8765`. Use `sudo sentinel status|start|stop|restart|logs|doctor|repair|backup|restore|upgrade|uninstall`. Uninstall preserves projects/evidence/reports/audit/authorization documents unless the operator supplies both destructive purge flags and types the confirmation phrase.

**Compatibility status:** R17.9 DEV1 was source-tested and preflighted in a Debian 13 amd64 container. The complete installer, Kali, separate Debian host, ARM64, offline installation and real service deployment have not yet been certified. Do not infer target support from the dependency-gated detector alone.

---

## R17.8 Automation and Extensibility — preserved subsystem

**Local-first, human-authorized security assessment platform for Kali Linux and Debian-family systems.** R17.8 continues R17.7 DEV1, preserving the R14 analyst, R16 workflow architecture, R17.2 unified execution engine, R17.4 orchestration and R17.6 wireless/reverse-engineering modules. R17.8 routes all eight workflow handlers through the persistent approved job engine and adds signed plugins, isolated execution, authenticated workers, durable queues, webhooks and CI metadata integrations.

> Use only on systems for which you have explicit written authorization. Human reviewers approve assessment scope; the AI cannot authorize operations. SENTINEL intentionally excludes credential theft, stealth persistence, destructive attacks, uncontrolled lateral movement, data exfiltration, Wi-Fi deauthentication/jamming, unauthorized packet injection, pairing bypass and uncontrolled exploitation.

### R17.8 implementation details

- All eight assessment workflow node types execute through the R17.2 unified job engine. Every run waits for independent reviewer approval and current authorization/scope revalidation.
- Persistent queue recovery, dependencies, idempotency, atomic job claims, durable retries, dead-letter replay with fresh approval, cancellation, concurrency limits and schedule locks.
- Plugin SDK `1.0.0` / API `17.8`: Ed25519-signed manifests and packages, recursive JSON schemas, explicit project grants and revocation. Third-party code runs only in a bubblewrap sandbox; if isolation is unavailable, execution fails closed.
- mTLS worker gateway and reference worker agent with short-lived certificate-bound credentials, project assignments, lease renewal and recovery. Remote jobs are restricted to safe HTTP and TCP connect/TLS metadata.
- Signed outbound HTTPS webhooks and replay-protected GitHub Actions, GitLab CI and generic CI event ingestion. CI events never start or approve assessments.
- See `docs/R17_8_AUTOMATION_EXTENSIBILITY.md`, `R17_8_TEST_REPORT.md` and `BUILD_STATUS.md` for setup, limitations and verification.

## R17.7 Local AI Analyst

The **Local AI Analyst** is a project-scoped evidence reader and proposal/report drafter. It is not a tool runner or authorization authority.

- Detects local Ollama, lists installed/running models, verifies selected model tags and estimates RAM/VRAM fit; context and inference concurrency are bounded.
- Ingests PDF, DOCX, TXT, Markdown, source code and structured JSON evidence; extracts bounded text, redacts common secrets, fingerprints sources and chunks documents.
- Uses local Ollama embeddings when configured and available, with lexical retrieval fallback. Retrieved chunks carry source/document references.
- Adds finding correlations, missing-evidence and false-positive review indicators, contradiction candidates and assessment progress to the analyst context.
- Removes unknown citation tokens and flags unsupported factual sentences; generated plans remain proposals and require independent human review.
- Imported evidence is untrusted. Common prompt-injection lines are quarantined. The model receives no tool interface and cannot approve or execute operations.
- Includes a repeatable seven-case local policy evaluation suite.

See `docs/R17_7_LOCAL_AI_ANALYST.md`, `R17_7_TEST_REPORT.md`, `R17_7_DEV1_MANIFEST.md` and `CHANGELOG_R17_7.md`. R17.7 uses additive SQLite schema 21 and preserves earlier records/migrations.

## R17.4 Assessment Orchestrator

The **Assessment Orchestrator** workspace links an existing authorized R5 project to the shared R17.2 job engine and carries the assessment through discovery, assessment, correlation, validation, evidence integrity, report approval and closure. It does not invent results: every configured operation uses a registered adapter and every job still requires independent reviewer approval.

- Create a project from a current approved authorization document; register exact-scope assets and assign operators/reviewers.
- Approve the assessment plan independently; reject or revoke it as a reviewer.
- Run configured R5–R16 adapters through the shared job registry; failed stages can be retried as new approval-gated attempts.
- Correlate duplicate fingerprints without deleting source records; record false-positive statuses and missing evidence.
- Require exact R11 plan approval for validation. If validation is not in scope, an explicit reason is recorded and the stage is labelled skipped—not passed.
- Verify SHA-256 for project evidence, R11 validation evidence and protected original R12 source bundles.
- Generate separate executive and technical reports. Both require independent R15 approval before closure.
- Verify pending approvals, terminal jobs, report integrity and evidence integrity before closing the assessment.

See `docs/R17_4_ASSESSMENT_ORCHESTRATION.md`, `docs/R17_4_TEST_REPORT.md`, `CHANGELOG_R17_4.md` and `R17_4_DEV1_MANIFEST.md` for operation-plan examples, APIs, recovery and limitations. Authorization PDFs are uploaded and independently reviewed through the existing Authorization workflow before the R17.4 project form accepts the document ID.

## R4 features

- **System Health:** Kali/Debian identity, release/rolling state, kernel, architecture, desktop environment, CPU/load, RAM, GPU, disk, DNS-only connectivity, wireless/Bluetooth interfaces, package repository-cache state, Python/Node/npm/pipx/Docker/Podman/Ollama availability, privilege state and database/audit/worker health.
- **Tool Manager:** fixed tool registry with executable path, installed/expected version, installation source, health, dependencies, compatibility and last check. Selectable profiles can install or update supported packages from trusted official distro repositories.
- **Job Monitor:** persisted jobs, bounded live output, progress, cancellation, exit/error state, job history and downloadable installation logs.
- **Restricted package broker:** optional, separate root-owned Unix-socket service. It accepts only repository refresh and fixed package IDs; no arbitrary shell command, executable path or package string is accepted. The API/frontend remain unprivileged.
- **Shared asset/evidence database:** authorized targets become scoped asset records; scanner findings are linked to assets, scans and SHA-256 evidence records. R3 targets are migrated as legacy/unverified assets, never silently promoted to authorized; existing wireless approvals are carried forward only while their parent authorization is approved and unexpired.
- **Database operations:** ordered checksum-tracked migrations, foreign-key enforcement, append-only SHA-256 audit chain, SQLite online backup, reviewer-key-gated restore and integrity/audit validation.

See `docs/ARCHITECTURE_R4.md` and `docs/INSTALLATION_R4.md` for trust boundaries and broker setup. The broker is optional; without it, package installation/update jobs fail safely without changing packages. Upstream-only tools without a verified official APT package are reported as manual/unavailable.

## Local AI

Ollama is optional. If it is already installed, the installer detects whether its local API is responding and writes a conservative model suggestion based on RAM. It does not install Ollama or download a model automatically. AI is an evidence analyst only and cannot approve scope or invoke tools autonomously.

## Existing R3 functionality

R3 authorization-document upload/review, exact-host target registration, existing scanner adapters, wireless inventory, Bluetooth discovery and reviewer-gated exact-device operations are retained. R4 database migrations preserve R3 records and the existing `/api/health` response contract.

## Historical R17.4 verification baseline

The R17.4 archive was a partial source checkpoint and not a production-certified build. Current R17.9 verification and limitations are recorded at the top of this README, `BUILD_STATUS.md` and `R17_9_TEST_REPORT.md`. The backend suite passed **359/359 tests across 29 test modules in bounded batches**. The controlled end-to-end test runs actual R12 static source analysis and an independently approved R11 evidence-only validation, verifies original evidence, generates executive and technical reports, obtains reviewer approval for both, and closes the assessment. It is not a live network discovery or exploitation test. Frontend syntax transpilation passed for 18 TS/TSX files. `npm run build` remains blocked because React, React DOM, Lucide and related types are not installed; no network package install was attempted. The host is Debian 13 x86_64, not Kali 2026.3. Live network lab, Windows, ARM64, packaged Electron, live Ollama, external scanner integrations, browser E2E, encrypted source evidence and evidence-file backup/restore remain unverified. Original R12 source bundles use local filesystem permissions but are not encrypted at rest. Read the R17.4 docs and previous R17.3 compatibility report before deployment.

Run tests from the project root:

```bash
python -m compileall -q backend/app tests
python -m unittest discover -s tests -v
bash -n install.sh
```

The frontend sources were syntax-transpiled with the globally available TypeScript compiler. Full `npm run build` must be run in a network-enabled build environment after installing frontend dependencies.

## Launcher commands

```bash
./sentinel          # start local frontend/backend
./sentinel status   # check local services
./sentinel doctor   # inspect local runtime/tool availability
./sentinel logs     # follow local logs
./sentinel stop     # stop recorded processes
```

Application data, authorization documents, SQLite and logs are stored locally under `data/` and `logs/`.

## R5 Recon Workspace (Development 1)
R5 adds authorization-document-anchored assessment projects and a shared global asset inventory. Project links avoid duplicate asset rows; typed asset IDs are normalized and validated (including IP/CIDR boundaries). Project relationship records, inventory snapshots, change history, and JSON export are available through the local API and Recon Workspace.


R5 scope at this checkpoint is **inventory and project intelligence**, not active recon: DNS/CT collection, subdomain enumeration, port probing, web crawling, topology discovery, and scheduled live discovery remain unimplemented. Snapshot comparisons are based only on records already entered/imported; they do not synthesize observations.

## R6 — Vulnerability Intelligence (DEV1)

R6 adds project-scoped vulnerability findings, evidence correlation, contextual risk,
CVE/EPSS/KEV intelligence caching, lifecycle management and the Vulnerability Intel
workspace. See [R6 documentation](docs/R6_VULNERABILITY_INTELLIGENCE.md) and
[R6 manifest](R6_DEV1_MANIFEST.md) for supported adapters and limitations.

## R7 — Web Application & API Security (DEV1)

R7 adds the **Web & API Security** workspace: exact-scope HTTP inspection, redacted history, optional mitmproxy capture, same-origin crawler, form/parameter/JavaScript route inventory, OpenAPI/Postman and GraphQL/SOAP/WebSocket endpoint inventory, test-role metadata, operator-recorded role comparisons, passive HTTP checks, and R6 finding correlation. See [R7 documentation](docs/R7_WEB_API_SECURITY.md) and [R7 manifest](R7_DEV1_MANIFEST.md). Mutating HTTP methods and exploit payload testing remain disabled in this development release.


## R8 — Network & Infrastructure Security (DEV1)

R8 adds scoped read-only TCP/TLS service inventory, database service metadata, partial local Linux/Windows audits, operator-supplied container/Kubernetes/cloud inventory imports, network review evidence and infrastructure graph links. See `docs/R8_NETWORK_INFRASTRUCTURE_SECURITY.md`. Cloud/container/Kubernetes CLI adapters are readiness-only in DEV1; do not treat them as live scanners.

## R9 Wireless & Hardware Lab

R9 adds a project-scoped Wireless Lab with Linux hardware capability inventory, cached Wi-Fi observations, reviewer-approved exact-device permissions, BlueZ discovery/inspect/pair/connect, offline tshark PCAP/PCAPNG analysis, offline I/Q FFT spectrum visualization, and manual NFC/IoT inventory evidence. Every sensitive operation is checked against the current approved project document, exact asset, operation, named operator and typed confirmation. No radio configuration changes, deauthentication, jamming, credential capture, unauthorized injection, Bluetooth impersonation, NFC cloning/emulation, or SDR transmission are included.

See `docs/WIRELESS_LAB.md` for API routes, capability evidence labels, retained legacy behavior, verification status and outstanding hardware integrations. R9 DEV1 is not a physical hardware certification; full GATT, live SDR and NFC reader integrations remain future work.

## R10 — Identity & Directory Security (DEV1)

R10 adds normalized identity inventory and a project-scoped privilege graph for Active Directory exports, Entra ID, AWS IAM, Google Cloud IAM and Windows local identity. Fixed read-only Azure CLI, AWS CLI and gcloud queries are available when installed and require exact approved tenant/account/project matching; local Windows inventory uses fixed read-only PowerShell commands. AD inventory supports read-only LDAPS/GSSAPI collection; GPO policy settings, ADCS templates and Kerberos policy validation remain export-import only. Findings cover privilege, MFA metadata, broad permissions, trust/delegation/certificate-template indicators and selected directory policies. Remediation is tracked in SENTINEL without modifying source identities. See `docs/R10_IDENTITY_DIRECTORY_SECURITY.md`.

R10 DEV1 status: backend tests and TSX syntax checks are recorded in `R10_TEST_RESULTS.txt`. Physical Windows/directory/cloud tenant validation and the full frontend production build remain outstanding.


## R11 Controlled Validation

See [R11 Controlled Validation](docs/R11_CONTROLLED_VALIDATION.md) for approval-gated evidence review, disposable local lab marker, execution history and cleanup behavior. Remote Metasploit and external Atomic execution remain disabled.

## R12 Code Security & Reverse Engineering

R12 adds project-scoped offline source/secret scanning, dependency manifest inventory, CycloneDX SBOM generation and comparison, uploaded Git snapshot/history review, PE/ELF metadata inspection, Docker-save image metadata review, and safe ZIP/TAR firmware inventory. Uploaded source, binaries, container images and firmware are not executed or extracted to disk. See `docs/R12_CODE_SECURITY_REVERSE_ENGINEERING.md` for supported formats, limits and adapter status.

## R13 — Purple Team and Forensics (DEV1)
R13 adds project-authorized incident cases, JSONL/syslog-like log normalization, secret masking, event timelines, candidate MITRE ATT&CK mappings, sample-log detection rule validation, SIEM-oriented Sentinel/ECS/Splunk JSON exports, manual EDR outcome records and forensic evidence custody. Evidence originals are retained separately from working copies; SHA-256 verification gates working-copy export and custody actions are audited. Native EVTX parsing and live SIEM/EDR connectors are not included. See `docs/R13_PURPLE_TEAM_FORENSICS.md` and `R13_TEST_RESULTS.txt`.


## R14 DEV1 — Local AI Security Analyst

R14 adds a loopback-only Ollama analyst, explicit model management, authorized project context, evidence references, project-scoped knowledge retrieval, proposed workflow generation and executive/technical report drafts. AI cannot approve or execute operations. See `docs/R14_LOCAL_AI_SECURITY_ANALYST.md` and `R14_TEST_RESULTS.txt`. Release is DEV1; live Ollama inference and full frontend production build remain unverified.


## R15 — Reporting and Professional Workflow

R15 adds executive/technical/combined reports, PDF/HTML/DOCX/CSV/JSON export, evidence hash validation, finding lifecycle and retesting, named risk acceptance, project-scoped collaboration, a read-only client portal, curated compliance crosswalks and assessment comparison. See [docs/R15_REPORTING_COLLABORATION.md](docs/R15_REPORTING_COLLABORATION.md) and [RELEASE_NOTES_R15_DEV1.md](RELEASE_NOTES_R15_DEV1.md) for bootstrap, API, workflow and limitations.


## R16 Automation and Extensibility

See `docs/R16_AUTOMATION_EXTENSIBILITY.md` for workflow, schedule, webhook, plugin and worker security details. R16 DEV1 workflow nodes are read-only summaries; plugin code and remote worker transport are not enabled.


## R17 final security audit and release candidate

R17 adds release packaging hygiene and audit documentation, removes runtime data from the source archive, and updates the installer to check platform/architecture/disk, protect the reviewer secret, and initialize/upgrade the local database. It does not add unrelated assessment features.

- [Final security audit](docs/R17_FINAL_SECURITY_AUDIT.md)
- [Security model](docs/R17_SECURITY_MODEL.md)
- [Architecture](docs/R17_ARCHITECTURE.md)
- [Installation](docs/R17_INSTALLATION.md)
- [Upgrade and recovery](docs/R17_UPGRADE_GUIDE.md)
- [Troubleshooting](docs/R17_TROUBLESHOOTING.md)
- [Tool compatibility matrix](docs/R17_TOOL_COMPATIBILITY.md)
- [Test report](R17_TEST_REPORT.md)

**Historical R17 RC1 decision (superseded):** the original R17 RC1 audit identified legacy authentication and SSRF gaps. R17.1 DEV2 added the global session boundary and DNS-pinned R7 transport; see the R17.1 remediation notes for remaining role/scope limitations.

**Historical release decision (R17.2 DEV1, superseded):** the API was loopback-only with no remote browser deployment. R17.9 adds an explicit same-host TLS reverse-proxy mode with exact hostname allowlisting; direct public API binding remains disabled. R4 privileged execution and legacy R16 schedules/triggers/remote workers remain separate migration paths.


## R17.2 — Unified Execution Engine (DEV1)

The `Execution Center` submits project-scoped jobs to one persisted registry. Every job requires an independent reviewer approval, and the engine revalidates current project authorization, owner membership, exact asset scope and approval before execution. It supports bounded workers, idempotency, project quotas, progress/events, cancel, timeout, cooperative pause/resume, retry and restart recovery. Results are linked to project/asset/finding/evidence/execution/authorization identifiers.

See `docs/R17_2_EXECUTION_ENGINE.md` for the adapter catalog, API, lifecycle and explicit migration gaps. The adapter catalog includes honest snapshot-only modes plus constrained operations such as local dependency scanning, safe HTTP/TCP observation, R10 inventory import, approved R11 validation, R13 log ingestion and read-only R16 workflow nodes; R12 performs static source analysis. R4 privileged jobs and some legacy R16 execution triggers remain separate. Do not interpret this as full migration of every legacy execution path.


## R17.3 — Operational Tool Integration (DEV1)

R17.3 adds a 67-entry typed tool registry, product-identity/version verification, dependency/platform checks, bounded safe local diagnostics, typed argument validation, per-adapter output/error parser identifiers, resource/timeout metadata and explicit adapter implementation states. The R4 Tool Manager displays per-tool Installed / Compatible / Tested / Failed status and remote intelligence source limitations. No packages are installed automatically.

See `docs/R17_3_OPERATIONAL_TOOL_INTEGRATION.md`, `docs/R17_3_COMPATIBILITY_MATRIX.md`, `docs/R17_3_TEST_REPORT.md` and `docs/reports/R17_3_tool_inventory.json`. R17.3 DEV1 is a partial checkpoint: most external executables are missing on the verification host; remote intelligence, live target tools, cloud/DB/identity/hardware and Kali/ARM64 integrations remain unverified.
