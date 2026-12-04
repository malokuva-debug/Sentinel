# Engineering roadmap

## Phase 1 — Foundations and trust
- Shared project/asset inventory and scope service for every scanner/protocol adapter.
- Human-reviewed authorization records, expiry, exclusions, revocation and tamper-evident audit.
- Tool registry, runtime capability inventory, safe defaults and reproducible install.
- Persisted job engine, dependency health, migrations, backup/restore and API hardening.

## Phase 2 — Network and wireless inventory
- Integrate local radio inventory with explicit passive/active labels.
- Add private-CIDR host discovery, then operator-approved service inventory.
- Add Wi-Fi AP posture/channel analysis; keep active RF tests out of default profiles.
- Add Bluetooth/BLE metadata inventory and safe service-advertisement interpretation.
- Add asset deduplication and manual scope promotion; never auto-scan discoveries.

## Phase 3 — Web/API depth
- Scope-aware crawler with redirect/DNS/IP revalidation.
- Passive API schema review (OpenAPI/Postman imports), security-header and cookie checks.
- Authenticated test sessions only for explicitly supplied test accounts; no credential guessing.
- Reviewed template catalog with signatures/checksums and per-template impact metadata.

## Phase 4 — AI analyst and evidence
- Structured finding schema with confidence, evidence, CWE/CVE mapping and uncertainty.
- Local model benchmark and hardware-aware selection; model cannot authorize or autonomously call tools.
- Cross-tool correlation, deduplication, false-positive workflow, remediation and retest guidance.
- HTML/PDF/JSON reports and exportable evidence bundles.

## Phase 5 — Release hardening
- Unit, integration, scope-bypass, cancellation and regression tests.
- Test only against owned intentionally vulnerable labs.
- SBOM, dependency pinning, signed release artifacts, CI and vulnerability disclosure policy.
- Clean Kali 2026.3 install matrix, ARM64 smoke tests and physical wireless hardware verification.

A phase is complete only when its tests and documentation are shipped. Roadmap items are not represented as implemented features.

## R2 wireless lab increment — retained
- Adapter inventory, cached NetworkManager AP observations and bounded Bluetooth discovery.
- Reviewer-key-gated, document-linked exact wireless asset approvals.
- Exact-device Bluetooth pair/connect/inspect operations, each requiring approved per-device operation and fresh operator confirmation.
- Pairing relies on the operating-system pairing agent and any physical passkey confirmation; SENTINEL does not bypass pairing security or trust devices automatically.
- Wi-Fi deauthentication, packet injection, credential capture, rogue AP workflows and unauthorized access remain excluded.

## R4 core engine and Kali compatibility — development candidate

Implemented:
- Kali/Debian release/rolling, desktop, kernel, architecture, runtime, hardware, privileges, interfaces and APT repository-cache diagnostics.
- Fixed tool registry with version/dependency/compatibility health and selective install/update profiles.
- Persisted background jobs, live WebSocket output, progress, cancellation, error classification and bounded artifacts.
- Optional restricted root APT broker, loopback-only non-root API and per-process resource limits.
- Shared asset/evidence schema with scan/finding linkage; ordered SQLite migrations, R3/DEV3 data preservation, backup/restore, FK/integrity checks and audit-chain validation.
- Tool Manager, Job Monitor and System Health frontend pages.

Remaining release gates: real Kali 2026.3 install/build and package-broker validation, ARM64 smoke test, physical wireless inventory, full npm/Vite production build, and unified scanner/job execution abstraction. See `docs/R4_STATUS.md` and `docs/COMPATIBILITY_MATRIX.md`.

## R5 Reconnaissance and Asset Intelligence
- [x] Project and approved authorization linkage (exact-scope limitation)
- [x] Shared canonical asset inventory / project associations
- [x] Relationship data and graph API
- [x] Inventory snapshot/change ledger and JSON export
- [x] Recon Workspace UI foundation
- [ ] Project editing, operator permissions and project lifecycle controls
- [ ] Passive DNS/CT enrichment with vetted sources and explicit consent/scope review
- [ ] Controlled tool adapters, scope revalidation, job progress and artifact storage
- [ ] Interactive graph UI, filters and search
- [ ] Continuous scheduling, cancellation and test coverage on Kali

R5 status: DEV1 delivers project-linked inventory, strict scope checks, shared asset dedup, relationship API, snapshots/diffs and JSON export. Active recon integration and interactive graph/scheduling are still open and must not be reported complete.

- **R6 DEV1 delivered:** vulnerability record model, contextual risk, lifecycle, project-scoped evidence correlation, dashboard, cached on-demand NVD/FIRST/CISA intelligence and conservative scanner command adapters. R6 remains in development pending vendor-output parsers, Greenbone configuration, full frontend build, and live integration validation.

## R7 Web Application & API Security (DEV1)
- [x] Project-scoped HTTP request inspector and redacted request/response history
- [x] Optional exact-host mitmproxy capture bridge
- [x] Same-origin, bounded GET-only crawler with forms, parameters, JS references and auth-boundary hints
- [x] OpenAPI/Swagger and Postman import; GraphQL/SOAP/WebSocket endpoint inventory
- [x] Test identity metadata without credential storage; operator-recorded role comparison
- [x] Passive security-header, CORS, cookie and server-error checks
- [x] R7 finding lifecycle and R6 vulnerability/evidence correlation
- [x] Local intentionally vulnerable HTTP fixture and scope/redaction integration tests
- [ ] Full transparent browser proxy management and dedicated profile/CA lifecycle
- [ ] Approved active test plans for injection, SSRF, traversal, uploads, CSRF, redirects, JWT, rate limits and WebSocket protocol checks
- [ ] Automated authenticated session management and role-differential execution
- [ ] Full frontend production build and Kali 2026.3 validation

R7 status: DEV1 implements controlled HTTP inspection, crawler/API inventory and passive assessment. It is not a full active DAST engine; unimplemented test classes and validation gates are explicitly listed in `docs/R7_WEB_API_SECURITY.md`.

- R8 Network & Infrastructure Security: DEV1 implemented with bounded TCP/TLS inventory, DB metadata, partial local host audits, import/review evidence and graph integration. Live Docker/Podman/Kubernetes/cloud adapters and protocol-native checks remain outstanding.

## R9 Wireless & Hardware Lab (DEV1)
- [x] Preserve R3+ wireless APIs and existing Bluetooth reviewer approval model
- [x] Linux Wi-Fi/USB/BlueZ inventory with capability confidence labels
- [x] Cached Wi-Fi AP inventory and historical observations
- [x] Reviewer-gated exact device registration and per-operation permission records
- [x] Approved BlueZ controller discovery, device inspect, pair and connect flows
- [x] Offline PCAP/PCAPNG protocol hierarchy analysis through tshark when installed
- [x] Offline unsigned-8-bit I/Q FFT and spectrum bins
- [x] Manual permission-gated NFC/IoT inventory evidence
- [x] Hardware, Wi-Fi, Bluetooth, capture, SDR, NFC/RFID, IoT and audit UI tabs
- [ ] Full BlueZ GATT characteristic discovery/read adapter; GATT writes remain disabled
- [ ] Physical RTL-SDR validation; live receive-only adapters for other SDR families
- [ ] Live NFC test-tag reader adapter
- [ ] Protocol-native IoT audits, channel utilization and antenna capability inventory
- [ ] Physical Kali/wireless/SDR/NFC validation and full frontend production build

R9 DEV1 status: 132 backend tests pass. Hardware support is reported only at the evidence level available; no physical hardware certification is claimed. See `docs/WIRELESS_LAB.md` and `R9_DEV1_MANIFEST.md`.

## R10 — Identity & Directory Security (DEV1)

R10 introduces schema-10 normalized identity inventory, graph, risk findings, remediation tracking and exact-target reviewer permissions. Azure CLI, AWS CLI and Google Cloud CLI have fixed read-only query paths with tenant/account/project checks; Windows local inventory uses fixed PowerShell read-only queries. Active Directory JSON export ingestion is supported, while live LDAP/GPO/ADCS/Kerberos collection and deeper Entra/AWS/GCP coverage remain future work. See `docs/R10_IDENTITY_DIRECTORY_SECURITY.md`.


## R11 — Controlled Validation and Adversary Emulation

DEV1 implements an allowlisted local validation engine, exact-target independent approvals, offline evidence review, file-contained disposable lab marker, execution history and verified cleanup. External Metasploit/Atomic execution, VM/container orchestration and sensor-based control validation remain future work.

## R12 — Code Security and Reverse Engineering

R12 DEV1 provides offline SAST/secret heuristics, supported manifest inventory, CycloneDX SBOM generation/comparison, uploaded Git metadata review, bounded ELF/PE static metadata, Docker-save config inspection and safe firmware archive inventory. Full advisory feeds, comprehensive language parsers, container layer scanning, deep binary imports/symbols/disassembly, firmware filesystem extraction and isolated fuzzing remain future integration work.

## R13 — Purple Team and Forensics (DEV1)
R13 provides project-authorized event ingestion and normalization, candidate ATT&CK mapping, sample-log detection validation, SIEM-oriented structured export, manual EDR outcome recording, incident cases, timeline, evidence copy/hash/custody management and R6 remediation linkage. Native SIEM/EDR APIs, EVTX parsing and externally immutable evidence retention remain future work.


## R14 status
R14 DEV1 adds local Ollama analyst, authorized project context, knowledge retrieval, evidence-referenced chat, scope-validated proposals and report drafts. Live Ollama and production frontend validation remain outstanding.


## R15 — Reporting and Professional Workflow (DEV1)

Implemented: report snapshots and exports, evidence integrity, finding lifecycle/retest, risk acceptance, local multi-user project roles, read-only client report access, starter compliance crosswalks and assessment comparisons. Remaining release work: full frontend build/browser validation, broader module finding normalization, complete normative control libraries, external identity integration, remote client portal deployment and production hardening.


## R16 — Automation and extensibility (DEV1 delivered)
- Workflow orchestration, scheduling, signed event intake, plugin manifest SDK, CI event intake and local worker control plane delivered.
- Production-grade remote worker isolation, plugin runtime sandbox, outbound webhook delivery and HA scheduling remain future hardening work.
