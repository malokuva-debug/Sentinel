# SENTINEL R17.3 — Operational Tool Integration (DEV1)

**Baseline:** R17.2 DEV1  
**Status:** partial development checkpoint; not production-certified  
**Host used for compatibility verification:** Debian GNU/Linux 13 (trixie), Linux x86_64, kernel 6.18.57

## 1. Scope and verification semantics

R17.3 replaces name-only executable discovery with a fixed adapter registry. Each registered adapter declares:

- stable tool ID, name, category and purpose;
- executable name and resolved absolute path (when installed);
- expected version and detected version output;
- supported operating systems and dependency list;
- required permissions and supported operation names;
- typed argument schema (where the operation accepts arguments);
- output parser and error parser identifiers;
- safe local self-test argument array;
- timeout and output/resource limits;
- authorization requirements and adapter implementation status.

The following states are intentionally distinct:

1. **Installed:** `shutil.which` resolved the executable on PATH.
2. **Identity verified:** version output matches the expected product identity, not merely the executable filename.
3. **Compatible:** detected version satisfies the configured major-version policy.
4. **Safe local test passed:** a fixed, bounded, non-target diagnostic returned exit code 0 and its output was parsed.
5. **Operational adapter:** module-specific code exists for the declared operation. This still does not mean a target operation was run in the current compatibility audit.

A version command is not a vulnerability scan. The local diagnostics do not contact assessment targets, cloud tenants, databases, remote CVE feeds, wireless devices or Kubernetes clusters.

## 2. Adapter registry and execution boundary

`backend/app/tool_registry.py` is the registry source of truth. `GET /api/r4/tools` returns the registry, per-tool discovery/diagnostic results, selectable installation profiles and the separate remote intelligence source catalog.

`discover_tools()` performs bounded local diagnostics only:

- executable lookup uses PATH and reports the resolved path;
- version probes use fixed argument arrays, no shell, no stdin, a sanitized environment, a 5-second timeout and an 8 KiB output limit;
- safe tests use fixed adapter-owned argument arrays, at most 8 seconds and 8 KiB output;
- nonzero exit codes, timeout, output overflow, malformed/empty JSON and wrong executable identity are not marked as passed;
- dependencies are independently checked and missing dependencies suppress the safe test;
- unsupported operating systems are reported as unsupported rather than missing.

`validate_operation()` validates tool ID, operation name, argument types, required/allowed fields, HTTP(S) URL form, host/domain syntax, opaque references, SQL parameter identifiers and lexical path traversal. It returns a validation record only. It does not build arbitrary argv or execute a command. Actual operations must use the existing module-specific fixed-argument adapter, R17.2 authorization gate, target scope checks and approval workflow.

No package installation is performed by discovery. The six existing install profiles remain separate and are constrained by the privileged broker's package allowlist. The new catalog entries do not silently expand that allowlist.

## 3. Existing module adapter review

| Area | Existing integration | R17.3 assessment |
|---|---|---|
| R5 / legacy scanner | Nmap, Subfinder, WhatWeb, ProjectDiscovery httpx, WAFW00F, testssl.sh, ZAP Baseline, Nuclei command profiles and parsers | Adapter code exists in the legacy scanner path. Executable/version and identity are now verified separately. The legacy scan path is not claimed as migrated to R17.2 for every module. |
| R5 DNS / certificates | System resolver and crt.sh passive lookup | Local resolver test uses `getent ahosts localhost` when available. crt.sh is a remote source and is explicitly not tested here. |
| R6 vulnerability | OSV Scanner, Trivy parsers/builders; Greenbone, Nikto, testssl and Lynis catalog/builders | R17.2 unified execution supports approved local OSV/Trivy scans. Greenbone requires a configured local GVM socket and exact pre-created single-host task. Nikto/Lynis are not enabled as generic target/host operations. |
| R7 web | Pinned HTTP fetcher, safe HTTP methods; ZAP baseline and mitmproxy addon sources | Safe HTTP integration exists. ZAP baseline is a legacy adapter; no live ZAP run. mitmproxy addon source exists, but managed proxy lifecycle/certificate/browser integration is incomplete. |
| R8 infrastructure | TCP connect-only observations, Linux and Windows read-only audit helpers; Docker/Podman/Kubernetes readiness catalog | TCP/local audit code exists. Container/orchestrator entries remain readiness-only; no daemon/cluster was contacted. |
| R9 wireless | `iw`, BlueZ `bluetoothctl`, cached Wi-Fi and local hardware inventory | Read-only inventory code exists. No monitor-mode switch, pairing, deauthentication, injection or RF transmission. No physical radio was validated here. |
| R10 identity | AD/Entra/AWS/GCP inventory normalization and permission-gated import | Supplied inventory import is implemented. LDAP/Kerberos/Samba executable entries are catalogued, but live CLI connectors are not implemented. |
| R11 validation | Exact-plan approval and controlled validation | Existing validation module remains separately approved. The registry does not start arbitrary tools for R11. |
| R12 code security | Built-in source/secret/dependency/binary/firmware parsers | Actual built-in static analysis exists. Gitleaks, Semgrep and Checkov executables are not wired into R12 execution. Ghidra/GDB/radare2 remain discovery-only; analyzed binaries are never executed. |
| R13 forensic | Redacted log ingestion and forensic parsing | Existing built-in parsers are used. External tool adapters are not inferred from executable presence. |
| R14 local AI | Loopback Ollama HTTP integration | Adapter code exists. Live Ollama/model inference was not tested; no model was downloaded. |
| R16 automation | Declarative workflow engine and bounded read-only workflow adapter | Read-only nodes only in R17.2; scheduled/triggered/external worker migrations remain outstanding. |

## 4. Tool families registered

The local registry includes 67 entries across reconnaissance/DNS/certificate tools, web tools, vulnerability/SBOM tools, Linux/Windows auditing, container/orchestration clients, database clients, wireless inventory, LDAP/Kerberos/AD utilities, code-security/reverse-engineering tools and Ollama/Java dependencies.

Remote intelligence catalog includes crt.sh, OSV API, NVD API, CISA KEV and GitHub Security Advisories. These are not executable files and are therefore reported separately from local installation/version state.

## 5. Safe local test examples

- `getent ahosts localhost`: local NSS resolver only; no external name is queried.
- `openssl version`: local binary/version diagnostic.
- `systemctl --version`: local systemd version; no service is started/stopped.
- `dpkg-query --version`: local package query utility version; no packages changed.
- `ip -Version` and `ss -V`: local iproute2 utility versions; no network operation.
- `java -version`: local Java runtime version.
- ProjectDiscovery httpx identity check: the detected `httpx` executable returned Python HTTPX usage text and did not match ProjectDiscovery identity. It was marked `wrong_executable_identity` and not run as a scanner.

All commands use the registry's bounded probe helper. No package installation, network scan, target HTTP request, DB login, Kubernetes context access, LDAP bind, Kerberos ticket acquisition or radio transmission was attempted.

## 6. Result normalization and error handling

Safe test records include exit code, parsed output summary or JSON structure, output byte count, and status. Errors are classified as dependency missing, permission denied, invalid arguments, malformed output, timeout, output overflow or generic tool error. Existing R3/R6 parsers remain the target-result parsers for their modules (Nmap, testssl, Nuclei, ZAP, OSV, Trivy, Greenbone, Nikto). The registry declares parser IDs for every adapter; a parser ID is not proof that the corresponding external executable was run.

## 7. Compatibility matrix

See [`R17_3_COMPATIBILITY_MATRIX.md`](R17_3_COMPATIBILITY_MATRIX.md) and machine-readable [`reports/R17_3_tool_inventory.json`](reports/R17_3_tool_inventory.json). The matrix is a point-in-time observation of this Debian 13 x86_64 build host, not a Kali compatibility certification.

## 8. Explicit gaps / next actions

1. Verify the full adapter set on a real Kali 2026.3 Rolling x86_64 installation and ARM64 where supported.
2. Install only deliberately selected tools through the approved broker or official upstream release process; then rerun safe self-tests and tool-specific parser fixtures.
3. Replace the Python HTTPX CLI collision with an identity-verified ProjectDiscovery httpx installation before enabling the R3 HTTPX scanner adapter.
4. Add operational tests for real local OSV/Trivy scans, ZAP baseline in a disposable local lab, GVM socket/task lifecycle, mitmproxy local-only proxy lifecycle, and Docker/Podman/Kubernetes read-only inventory.
5. Implement live LDAP/Kerberos/AD connector adapters with TLS validation, secret isolation, read-only identities and R17.2 job execution.
6. Wire Gitleaks/Semgrep/Checkov to the R12 local analysis lifecycle or explicitly retain built-in parsers as the supported path.
7. Implement headless Ghidra static analysis (no binary execution) with bounded workspace, timeout and parser tests.
8. Add signed/freshness-checked remote intelligence sync for OSV/NVD/CISA KEV/GitHub advisories and certificate transparency, with rate limiting and failure caching.
9. Migrate remaining legacy R3 scan execution into the R17.2 lifecycle without weakening authorization or cancellation.
10. Run browser/API end-to-end tests and a full frontend build in a dependency-enabled environment.

**Release decision:** R17.3 DEV1 is a verified adapter-discovery and local-diagnostic checkpoint, not a claim that every tool is installed or every target operation is operational.
