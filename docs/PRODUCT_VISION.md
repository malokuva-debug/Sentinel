# SENTINEL AI — Pro Workstation Product Vision

SENTINEL AI is intended to be a local-first, operator-controlled security assessment workstation for authorized penetration testers, blue teams, consultants, and lab users. It should unify evidence collection and analysis without pretending that an LLM is a scanner or that a scanner result proves exploitability.

## Product pillars

1. **Web & API assessment** — DNS/CT observations, HTTP/TLS posture, framework and server fingerprinting, safe crawling, security-header checks, passive ZAP baseline, reviewed non-mutating Nuclei checks, API schema/import analysis, and authenticated testing only through explicit user-configured test accounts and scope.
2. **Network & infrastructure** — private-range asset inventory, DNS/DHCP/ARP neighbor observations, bounded host discovery, conservative service inventory, SSH/RDP/SMB/SNMP configuration checks, TLS inspection, and segmentation evidence.
3. **Wi-Fi posture** — nearby AP metadata, channel congestion, encryption/authentication mode visibility, rogue/duplicate-SSID observations, and configuration recommendations. Active testing must be limited to a specifically authorized AP and isolated lab; no deauthentication, jamming, credential capture, or password cracking.
4. **Bluetooth & BLE posture** — nearby device discovery, advertised name/address/RSSI/service UUID metadata where available, inventory and exposure notes. No unauthorized pairing, connection attempts, service abuse, tracking, or data extraction.
5. **Endpoint & cloud posture** — local host hardening checks, package/configuration audit, container image metadata, cloud configuration review through read-only connectors, and secrets detection on user-supplied repositories without transmitting secrets to a model.
6. **AI analyst** — local Ollama model selection; correlate evidence; deduplicate; explain confidence and uncertainty; map to CVE/CWE/CVSS/OWASP where supported; recommend remediation; produce retest plans. The model cannot execute tools or expand scope.
7. **Reporting & workflow** — projects, assets, written scope, exclusions, approvals, evidence chain, audit log, findings lifecycle, retest status, HTML/PDF/JSON export, and reusable assessment templates.

## User experience

- Dashboard: active assessments, assets, critical findings, recent activity, tool health, model status.
- Workspaces: Web, Network, Wi-Fi, Bluetooth, Host, Cloud, Findings, Reports.
- Every module shows exactly what it will do, target scope, request intensity, expected impact, and whether it is passive or active.
- Active checks require a preview and explicit operator approval. Cancellation must stop child processes and record the result.
- Evidence-first findings: raw observation, source tool, timestamp, affected asset, reproducibility, confidence, and remediation.
- Offline-capable local UI; localhost-only by default; no telemetry by default.

## Quality bar for a real 10/10 release

A feature is not complete because a button exists. It needs unit tests, integration tests against intentionally vulnerable lab targets, cancellation tests, scope-boundary tests, reproducible evidence, error handling, clean-install tests on supported Kali versions, dependency pinning, and documented limitations. No “production-ready” claim until these gates pass.
