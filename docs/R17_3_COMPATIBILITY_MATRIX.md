# R17.3 Tool Compatibility Matrix

Generated: 2026-11-29T22:28:45.258156+00:00
Environment: Debian GNU/Linux 13 (trixie) · x86_64 · kernel 6.18.57

**Scope:** executable discovery, version identity/compatibility and fixed local diagnostics only. No assessment target, cloud tenant, database, wireless transmission or external intelligence feed was contacted.

- Registered local tool adapters: **67**
- Executables found on PATH: **8**
- Safe local diagnostics passed: **7**
- Compatibility/diagnostic failures: **1**
- Missing executables: **58**
- Unsupported on this platform: **1**

| Tool | Installed | Version | Compatible | Tested | Failed | Adapter implementation |
|---|---:|---|---|---|---|---|
| Nmap (`nmap`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| ProjectDiscovery Subfinder (`subfinder`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| OWASP Amass (`amass`) | Missing | — | Unknown | No | No | `discovery_only` |
| assetfinder (`assetfinder`) | Missing | — | Unknown | No | No | `discovery_only` |
| ProjectDiscovery dnsx (`dnsx`) | Missing | — | Unknown | No | No | `discovery_only` |
| ISC BIND dig (`dig`) | Missing | — | Unknown | No | No | `discovery_only` |
| BIND host (`host`) | Missing | — | Unknown | No | No | `discovery_only` |
| nslookup (`nslookup`) | Missing | — | Unknown | No | No | `discovery_only` |
| GNU libc getent (`getent`) | Yes | getent (Debian GLIBC 2.41-12+deb13u3) 2.41 / Copyright (C) 2024 Free Software Foundation,  | Yes | Yes | No | `discovery_only` |
| WHOIS client (`whois`) | Missing | — | Unknown | No | No | `discovery_only` |
| OpenSSL (`openssl`) | Yes | OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026) | Yes | Yes | No | `discovery_only` |
| WhatWeb (`whatweb`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| ProjectDiscovery httpx (`httpx`) | Yes | Usage: httpx [OPTIONS] URL /  | No (wrong_executable_identity) | No | Yes | `legacy_module_adapter` |
| WAFW00F (`wafw00f`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| testssl.sh (`testssl`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| OWASP ZAP Baseline (`zap`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| OWASP ZAP daemon/CLI (`zap_cli`) | Missing | — | Unknown | No | No | `discovery_only` |
| mitmproxy (`mitmproxy`) | Missing | — | Unknown | No | No | `addon_only` |
| Nuclei (`nuclei`) | Missing | — | Unknown | No | No | `legacy_module_adapter` |
| Nikto (`nikto`) | Missing | — | Unknown | No | No | `command_builder_only` |
| OSV-Scanner (`osv_scanner`) | Missing | — | Unknown | No | No | `unified_execution_adapter` |
| Trivy (`trivy`) | Missing | — | Unknown | No | No | `unified_execution_adapter` |
| Grype (`grype`) | Missing | — | Unknown | No | No | `discovery_only` |
| Syft (`syft`) | Missing | — | Unknown | No | No | `discovery_only` |
| Gitleaks (`gitleaks`) | Missing | — | Unknown | No | No | `built_in_static_analysis` |
| Semgrep (`semgrep`) | Missing | — | Unknown | No | No | `built_in_static_analysis` |
| Checkov (`checkov`) | Missing | — | Unknown | No | No | `built_in_static_analysis` |
| Greenbone gvm-cli (`gvm_cli`) | Missing | — | Unknown | No | No | `command_builder_only` |
| Lynis (`lynis`) | Missing | — | Unknown | No | No | `command_builder_only` |
| Docker CLI (`docker`) | Missing | — | Unknown | No | No | `readiness_catalog_only` |
| Podman (`podman`) | Missing | — | Unknown | No | No | `readiness_catalog_only` |
| Kubernetes kubectl (`kubectl`) | Missing | — | Unknown | No | No | `readiness_catalog_only` |
| Helm (`helm`) | Missing | — | Unknown | No | No | `discovery_only` |
| systemd systemctl (`systemctl`) | Yes | systemd 257 (257.9-1~deb13u1) / +PAM +AUDIT +SELINUX +APPARMOR +IMA +IPE +SMACK +SECCOMP + | Yes | Yes | No | `discovery_only` |
| dpkg-query (`dpkg_query`) | Yes | Debian dpkg-query package management program query tool version 1.22.22 (amd64). / This is | Yes | Yes | No | `discovery_only` |
| RPM (`rpm`) | Missing | — | Unknown | No | No | `discovery_only` |
| Uncomplicated Firewall (`ufw`) | Missing | — | Unknown | No | No | `discovery_only` |
| firewalld firewall-cmd (`firewall_cmd`) | Missing | — | Unknown | No | No | `discovery_only` |
| Linux audit userspace (`auditctl`) | Missing | — | Unknown | No | No | `discovery_only` |
| iproute2 ip (`iproute2_ip`) | Yes | ip utility, iproute2-6.15.0, libbpf 1.5.0 | Yes | Yes | No | `discovery_only` |
| iproute2 ss (`ss`) | Yes | ss utility, iproute2-6.15.0 | Yes | Yes | No | `discovery_only` |
| Windows PowerShell (`powershell_legacy`) | N/A | — | N/A (OS) | No | No | `discovery_only` |
| PowerShell (`powershell`) | Missing | — | Unknown | No | No | `discovery_only` |
| PostgreSQL client (`psql`) | Missing | — | Unknown | No | No | `discovery_only` |
| MySQL/MariaDB client (`mysql`) | Missing | — | Unknown | No | No | `discovery_only` |
| MongoDB Shell (`mongosh`) | Missing | — | Unknown | No | No | `discovery_only` |
| SQLite CLI (`sqlite3`) | Missing | — | Unknown | No | No | `discovery_only` |
| Redis CLI (`redis_cli`) | Missing | — | Unknown | No | No | `discovery_only` |
| sqlmap (`sqlmap`) | Missing | — | Unknown | No | No | `discovery_only` |
| iw (`iw`) | Missing | — | Unknown | No | No | `read_only_inventory_adapter` |
| wireless-tools iwconfig (`iwconfig`) | Missing | — | Unknown | No | No | `discovery_only` |
| BlueZ hciconfig (`hciconfig`) | Missing | — | Unknown | No | No | `discovery_only` |
| BlueZ tools (`bluez`) | Missing | — | Unknown | No | No | `read_only_inventory_adapter` |
| BlueZ bluetoothctl (`bluetoothctl`) | Missing | — | Unknown | No | No | `read_only_inventory_adapter` |
| usbutils lsusb (`lsusb`) | Missing | — | Unknown | No | No | `discovery_only` |
| pciutils lspci (`lspci`) | Missing | — | Unknown | No | No | `discovery_only` |
| OpenLDAP ldapsearch (`ldapsearch`) | Missing | — | Unknown | No | No | `inventory_import_only` |
| OpenLDAP ldapwhoami (`ldapwhoami`) | Missing | — | Unknown | No | No | `inventory_import_only` |
| MIT Kerberos kinit (`kinit`) | Missing | — | Unknown | No | No | `inventory_import_only` |
| MIT Kerberos kvno (`kvno`) | Missing | — | Unknown | No | No | `inventory_import_only` |
| Samba samba-tool (`samba_tool`) | Missing | — | Unknown | No | No | `inventory_import_only` |
| Ghidra headless analyzer (`ghidra`) | Missing | — | Unknown | No | No | `discovery_only` |
| GNU Debugger (`gdb`) | Missing | — | Unknown | No | No | `discovery_only` |
| radare2 (`radare2`) | Missing | — | Unknown | No | No | `discovery_only` |
| Rizin (`rizin`) | Missing | — | Unknown | No | No | `discovery_only` |
| Ollama (`ollama`) | Missing | — | Unknown | No | No | `local_http_adapter` |
| OpenJDK Java runtime (`java`) | Yes | openjdk version "21.0.12.1" 2026-08-18 / OpenJDK Runtime Environment (build 21.0.12.1+1-1- | Yes | Yes | No | `discovery_only` |

## Per-tool diagnostic records

### Nmap (`nmap`)
- Executable: `not found on PATH`
- Expected version: `7.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `nmap_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 150s; limits: 150s; 2MiB output; top 100 TCP ports; T2; version-light; bounded retries; no shell
- Argument schema: `{"authorized_tcp_discovery":{"required":["target"],"allowed":["target"],"types":{"target":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner has a fixed Nmap argument profile and text parser; live scan is not part of the safe local self-test.
- Operations: version_check, authorized_tcp_discovery; permissions: unprivileged for TCP connect; raw scan features require elevated capability

### ProjectDiscovery Subfinder (`subfinder`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `newline_domain_list_v1`; error parser: `exit_and_stderr_v1`; timeout: 90s; limits: 90s; 2MiB output; max-time 3m and DNS timeout 5s; passive only
- Argument schema: `{"passive_subdomain_enumeration":{"required":["domain"],"allowed":["domain"],"types":{"domain":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner has a passive subdomain command profile and result normalizer; target execution requires project scope.
- Operations: version_check, passive_subdomain_enumeration; permissions: unprivileged local user

### OWASP Amass (`amass`)
- Executable: `not found on PATH`
- Expected version: `4.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `amass_json_or_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"passive_enum":{"required":["domain"],"allowed":["domain"],"types":{"domain":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, passive_enum; permissions: unprivileged local user

### assetfinder (`assetfinder`)
- Executable: `not found on PATH`
- Expected version: `0.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `newline_domain_list_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"passive_subdomain_enumeration":{"required":["domain"],"allowed":["domain"],"types":{"domain":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, passive_subdomain_enumeration; permissions: unprivileged local user

### ProjectDiscovery dnsx (`dnsx`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `dnsx_jsonl_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"scoped_dns_query":{"required":["domain"],"allowed":["domain"],"types":{"domain":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, scoped_dns_query; permissions: unprivileged local user

### ISC BIND dig (`dig`)
- Executable: `not found on PATH`
- Expected version: `9.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `dns_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"scoped_dns_query":{"required":["domain"],"allowed":["domain"],"types":{"domain":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, localhost_dns_test; permissions: unprivileged local user

### BIND host (`host`)
- Executable: `not found on PATH`
- Expected version: `9.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `dns_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"localhost_dns_test":{"required":[],"allowed":[],"types":{}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, localhost_dns_test; permissions: unprivileged local user

### nslookup (`nslookup`)
- Executable: `not found on PATH`
- Expected version: `9.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `dns_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"localhost_dns_test":{"required":[],"allowed":[],"types":{}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, localhost_dns_test; permissions: unprivileged local user

### GNU libc getent (`getent`)
- Executable: `/usr/bin/getent`
- Expected version: `2.x`; detected: `getent (Debian GLIBC 2.41-12+deb13u3) 2.41 | Copyright (C) 2024 Free Software Foundation, Inc.`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; ::1 STREAM localhost ::1 DGRAM ::1 RAW 127.0.0.1 STREAM 127.0.0.1 DGRAM 127.0.0.1 RAW
- Output parser: `nss_lookup_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, localhost_dns_test; permissions: unprivileged local user

### WHOIS client (`whois`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `whois_record_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"authorized_whois":{"required":["domain"],"allowed":["domain"],"types":{"domain":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, authorized_whois; permissions: unprivileged local user

### OpenSSL (`openssl`)
- Executable: `/usr/bin/openssl`
- Expected version: `3.x`; detected: `OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)
- Output parser: `openssl_text_or_x509_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"authorized_tls_metadata":{"required":["host"],"allowed":["host"],"types":{"host":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, local_certificate_parse, authorized_tls_metadata; permissions: unprivileged local user

### WhatWeb (`whatweb`)
- Executable: `not found on PATH`
- Expected version: `0.6.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `whatweb_plugin_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 90s; limits: 90s; 2MiB output; aggression 1; authorized URL only
- Argument schema: `{"authorized_low_aggression_http_fingerprint":{"required":["url"],"allowed":["url"],"types":{"url":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner has a low-aggression command profile and observation normalizer.
- Operations: version_check, authorized_low_aggression_http_fingerprint; permissions: unprivileged local user

### ProjectDiscovery httpx (`httpx`)
- Executable: `/opt/pyvenv/bin/httpx`
- Expected version: `1.x`; detected: `Usage: httpx [OPTIONS] URL | `; compatibility: **wrong_executable_identity**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `projectdiscovery_httpx_jsonl_v1`; error parser: `exit_and_stderr_v1`; timeout: 90s; limits: 90s; 2MiB output; rate-limited; timeout 8s; retries 0
- Argument schema: `{"authorized_http_metadata":{"required":["url"],"allowed":["url"],"types":{"url":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner expects ProjectDiscovery httpx; executable identity must be verified because Python HTTPX installs a conflicting command name.
- Operations: version_check, authorized_http_metadata; permissions: unprivileged local user

### WAFW00F (`wafw00f`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `wafw00f_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 90s; limits: 90s; 2MiB output; one explicitly authorized URL
- Argument schema: `{"authorized_waf_fingerprint":{"required":["url"],"allowed":["url"],"types":{"url":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner has a fixed command profile and observation normalizer.
- Operations: version_check, authorized_waf_fingerprint; permissions: unprivileged local user

### testssl.sh (`testssl`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `testssl_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 180s; limits: 180s; 2MiB output; fast profile; authorized host only
- Argument schema: `{"authorized_tls_assessment":{"required":["host"],"allowed":["host"],"types":{"host":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner has a bounded TLS assessment profile and text parser.
- Operations: version_check, authorized_tls_assessment; permissions: unprivileged local user

### OWASP ZAP Baseline (`zap`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `zap_baseline_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 240s; limits: 240s; 2MiB output; passive baseline; no active attack rules
- Argument schema: `{"authorized_passive_baseline":{"required":["url"],"allowed":["url"],"types":{"url":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner has a passive baseline profile and JSON parser; Java is a required dependency.
- Operations: version_check, authorized_passive_baseline; permissions: unprivileged; Java runtime required

### OWASP ZAP daemon/CLI (`zap_cli`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `zap_api_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, configured_local_daemon_health; permissions: unprivileged local user

### mitmproxy (`mitmproxy`)
- Executable: `not found on PATH`
- Expected version: `10.x+`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `mitmproxy_event_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 180s; limits: 180s; 2MiB diagnostic output; explicit loopback bind; no transparent mode
- Argument schema: `No transparent interception; explicit local proxy configuration and project approval required`
- Adapter state: `addon_only` — A local addon source file exists; managed proxy lifecycle, certificate setup and browser integration are not implemented.
- Operations: version_check, local_addon_validation; permissions: unprivileged local user

### Nuclei (`nuclei`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `nuclei_jsonl_v1`; error parser: `exit_and_stderr_v1`; timeout: 240s; limits: 240s; 2MiB output; concurrency 1; rate capped; curated local templates; no interactsh
- Argument schema: `{"curated_template_scan":{"required":["url"],"allowed":["url"],"types":{"url":"str"}}}`
- Adapter state: `legacy_module_adapter` — R3 scanner uses the reviewed local template directory, fixed rate/timeout flags and JSONL parser.
- Operations: version_check, curated_template_scan; permissions: unprivileged local user

### Nikto (`nikto`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `nikto_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"authorized_http_assessment":{"required":["url"],"allowed":["url"],"types":{"url":"str"}}}`
- Adapter state: `command_builder_only` — R6 command builder/parser exists; no live target run is performed by this registry.
- Operations: version_check, authorized_http_assessment; permissions: unprivileged local user

### OSV-Scanner (`osv_scanner`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `osv_scanner_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 180s; limits: 180s; 2MiB output; exact approved local lockfile; no shell
- Argument schema: `{"local_lockfile_scan":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `unified_execution_adapter` — R6 parser and R17.2 unified local lockfile scan adapter; safe self-test is version-only.
- Operations: version_check, local_lockfile_scan; permissions: unprivileged local user

### Trivy (`trivy`)
- Executable: `not found on PATH`
- Expected version: `0.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `trivy_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 180s; limits: 180s; 2MiB output; exact approved local workspace; filesystem scanners only
- Argument schema: `{"local_filesystem_scan":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `unified_execution_adapter` — R6 parser and R17.2 unified local filesystem/dependency scan adapter; safe self-test is version-only.
- Operations: version_check, local_filesystem_scan; permissions: unprivileged local user

### Grype (`grype`)
- Executable: `not found on PATH`
- Expected version: `0.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `grype_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_sbom_scan":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, local_sbom_scan; permissions: unprivileged local user

### Syft (`syft`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `cyclonedx_or_spdx_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_sbom_generation":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, local_sbom_generation; permissions: unprivileged local user

### Gitleaks (`gitleaks`)
- Executable: `not found on PATH`
- Expected version: `8.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `gitleaks_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_repository_scan":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `built_in_static_analysis` — R12 has its own bounded secret-pattern scanner; Gitleaks executable is not wired to R12 execution.
- Operations: version_check, local_repository_scan; permissions: unprivileged local user

### Semgrep (`semgrep`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `semgrep_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_sast_scan":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `built_in_static_analysis` — R12 has built-in source rules; Semgrep executable is not wired to R12 execution.
- Operations: version_check, local_sast_scan; permissions: unprivileged local user

### Checkov (`checkov`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `checkov_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_iac_scan":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `built_in_static_analysis` — R12 has built-in manifest/configuration checks; Checkov executable is not wired to R12 execution.
- Operations: version_check, local_iac_scan; permissions: unprivileged local user

### Greenbone gvm-cli (`gvm_cli`)
- Executable: `not found on PATH`
- Expected version: `22.x+`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `greenbone_gmp_xml_v1`; error parser: `exit_and_stderr_v1`; timeout: 300s; limits: 300s; 8MiB XML cap; exact pre-created single-asset task only
- Argument schema: `{"configured_exact_asset_task":{"required":["target"],"allowed":["target"],"types":{"target":"str"}}}`
- Adapter state: `command_builder_only` — R6 has an exact-host pre-created-task builder and GMP parser; live Greenbone server/socket is not configured or tested.
- Operations: version_check, configured_exact_asset_task; permissions: configured local GVM socket; separate reviewer approval

### Lynis (`lynis`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `lynis_report_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `command_builder_only` — R6 catalog explicitly disables host-wide Lynis execution in the current release.
- Operations: version_check, authorized_local_host_audit; permissions: unprivileged partial audit; root-only checks unavailable

### Docker CLI (`docker`)
- Executable: `not found on PATH`
- Expected version: `20.x+`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `docker_client_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"read_only_daemon_inventory":{"required":["connection_ref"],"allowed":["connection_ref"],"types":{"connection_ref":"str"}}}`
- Adapter state: `readiness_catalog_only` — R8 describes read-only Docker inventory requirements; daemon integration is not implemented.
- Operations: version_check, read_only_daemon_inventory; permissions: docker socket access is effectively root; never grant by default

### Podman (`podman`)
- Executable: `not found on PATH`
- Expected version: `4.x+`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `podman_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"read_only_local_inventory":{"required":[],"allowed":[],"types":{}}}`
- Adapter state: `readiness_catalog_only` — R8 describes Podman readiness; live runtime integration is not implemented.
- Operations: version_check, read_only_local_inventory; permissions: unprivileged local user

### Kubernetes kubectl (`kubectl`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `kubernetes_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"read_only_context_inventory":{"required":["context_ref"],"allowed":["context_ref"],"types":{"context_ref":"str"}}}`
- Adapter state: `readiness_catalog_only` — R8 describes Kubernetes readiness; no cluster context is contacted by safe test.
- Operations: version_check, read_only_context_inventory; permissions: reviewed kubeconfig; project-bound read-only RBAC

### Helm (`helm`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `helm_yaml_or_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, local_chart_inspection; permissions: unprivileged local user

### systemd systemctl (`systemctl`)
- Executable: `/usr/bin/systemctl`
- Expected version: `252.x+`; detected: `systemd 257 (257.9-1~deb13u1) | +PAM +AUDIT +SELINUX +APPARMOR +IMA +IPE +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBCRYPTSETUP_PLUGINS +LIBFDISK +PCRE2 +PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAME`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; systemd 257 (257.9-1~deb13u1) +PAM +AUDIT +SELINUX +APPARMOR +IMA +IPE +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBCRYPTSETUP_PLUGINS +LIBFDISK +PCRE2 +PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAMEWO
- Output parser: `systemd_service_list_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_service_inventory; permissions: unprivileged local user

### dpkg-query (`dpkg_query`)
- Executable: `/usr/bin/dpkg-query`
- Expected version: `1.x`; detected: `Debian dpkg-query package management program query tool version 1.22.22 (amd64). | This is free software; see the GNU General Public License version 2 or`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; Debian dpkg-query package management program query tool version 1.22.22 (amd64). This is free software; see the GNU General Public License version 2 or later for copying conditions. There is NO warranty.
- Output parser: `dpkg_package_list_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_package_inventory; permissions: unprivileged local user

### RPM (`rpm`)
- Executable: `not found on PATH`
- Expected version: `4.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `rpm_package_list_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_package_inventory; permissions: unprivileged local user

### Uncomplicated Firewall (`ufw`)
- Executable: `not found on PATH`
- Expected version: `0.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `ufw_status_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_firewall_status; permissions: unprivileged local user

### firewalld firewall-cmd (`firewall_cmd`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `firewalld_status_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_firewall_status; permissions: unprivileged local user

### Linux audit userspace (`auditctl`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `linux_audit_status_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_audit_status; permissions: some status operations require CAP_AUDIT_CONTROL; no policy changes

### iproute2 ip (`iproute2_ip`)
- Executable: `/usr/sbin/ip`
- Expected version: `6.x`; detected: `ip utility, iproute2-6.15.0, libbpf 1.5.0`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; ip utility, iproute2-6.15.0, libbpf 1.5.0
- Output parser: `iproute2_inventory_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_interface_inventory; permissions: unprivileged local user

### iproute2 ss (`ss`)
- Executable: `/usr/bin/ss`
- Expected version: `6.x`; detected: `ss utility, iproute2-6.15.0`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; ss utility, iproute2-6.15.0
- Output parser: `socket_inventory_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_socket_inventory; permissions: unprivileged local user

### Windows PowerShell (`powershell_legacy`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `unsupported_platform`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `powershell_convertto_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_windows_inventory; permissions: unprivileged local user

### PowerShell (`powershell`)
- Executable: `not found on PATH`
- Expected version: `7.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `powershell_convertto_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_windows_inventory; permissions: unprivileged local user

### PostgreSQL client (`psql`)
- Executable: `not found on PATH`
- Expected version: `14.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `postgres_catalog_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_read_only_connection":{"required":["connection_ref"],"allowed":["connection_ref"],"types":{"connection_ref":"str"}}}`
- Adapter state: `discovery_only` — No database assessment connector is implemented; credentialed access is not attempted.
- Operations: version_check, configured_read_only_connection; permissions: dedicated read-only database account

### MySQL/MariaDB client (`mysql`)
- Executable: `not found on PATH`
- Expected version: `8.x+`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `mysql_json_or_table_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_read_only_connection":{"required":["connection_ref"],"allowed":["connection_ref"],"types":{"connection_ref":"str"}}}`
- Adapter state: `discovery_only` — No database assessment connector is implemented; credentialed access is not attempted.
- Operations: version_check, configured_read_only_connection; permissions: dedicated read-only database account

### MongoDB Shell (`mongosh`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `mongodb_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_read_only_connection":{"required":["connection_ref"],"allowed":["connection_ref"],"types":{"connection_ref":"str"}}}`
- Adapter state: `discovery_only` — No database assessment connector is implemented; credentialed access is not attempted.
- Operations: version_check, configured_read_only_connection; permissions: dedicated read-only database account

### SQLite CLI (`sqlite3`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `sqlite_integrity_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_local_db_integrity; permissions: filesystem permission to selected local database

### Redis CLI (`redis_cli`)
- Executable: `not found on PATH`
- Expected version: `6.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `redis_info_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_read_only_info":{"required":["connection_ref"],"allowed":["connection_ref"],"types":{"connection_ref":"str"}}}`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, configured_read_only_info; permissions: explicit endpoint and read-only ACL account

### sqlmap (`sqlmap`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `sqlmap_json_or_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"authorized_non_destructive_probe":{"required":["url","parameter"],"allowed":["url","parameter"],"types":{"url":"str","parameter":"str"}}}`
- Adapter state: `discovery_only` — No sqlmap execution adapter is enabled; active SQL injection tests require a separately reviewed design.
- Operations: version_check, authorized_non_destructive_probe; permissions: explicit target authorization and separate reviewer approval

### iw (`iw`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `iw_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `read_only_inventory_adapter` — R9 reads interface/driver capabilities; no radio mode change or transmission.
- Operations: version_check, read_only_interface_inventory; permissions: unprivileged; some interface metadata may require netlink permissions

### wireless-tools iwconfig (`iwconfig`)
- Executable: `not found on PATH`
- Expected version: `30.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `iwconfig_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_interface_inventory; permissions: unprivileged local user

### BlueZ hciconfig (`hciconfig`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `hciconfig_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_controller_inventory; permissions: unprivileged local user

### BlueZ tools (`bluez`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `bluez_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `read_only_inventory_adapter` — Alias for BlueZ controller inventory; no pairing or RF operation.
- Operations: version_check, read_only_controller_inventory; permissions: local BlueZ D-Bus; no pairing, advertising or RF transmit

### BlueZ bluetoothctl (`bluetoothctl`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `bluez_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `read_only_inventory_adapter` — R9 reads controller inventory and cached device properties; no pairing or transmission.
- Operations: version_check, read_only_controller_inventory; permissions: local BlueZ D-Bus; no pairing, advertising or RF transmit

### usbutils lsusb (`lsusb`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `lsusb_inventory_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_hardware_inventory; permissions: unprivileged local user

### pciutils lspci (`lspci`)
- Executable: `not found on PATH`
- Expected version: `3.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `lspci_inventory_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check, read_only_hardware_inventory; permissions: unprivileged local user

### OpenLDAP ldapsearch (`ldapsearch`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `ldif_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_read_only_ldap_query":{"required":["connection_ref","base_dn"],"allowed":["connection_ref","base_dn"],"types":{"connection_ref":"str","base_dn":"str"}}}`
- Adapter state: `inventory_import_only` — R10 normalizes supplied AD/identity exports; no live LDAP CLI connector is implemented.
- Operations: version_check, configured_read_only_ldap_query; permissions: explicit LDAP URI and read-only bind identity; TLS validation

### OpenLDAP ldapwhoami (`ldapwhoami`)
- Executable: `not found on PATH`
- Expected version: `2.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `ldap_identity_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_identity_check":{"required":["connection_ref"],"allowed":["connection_ref"],"types":{"connection_ref":"str"}}}`
- Adapter state: `inventory_import_only` — R10 normalizes supplied identity exports; no live LDAP CLI connector is implemented.
- Operations: version_check, configured_identity_check; permissions: explicit LDAP URI and read-only bind identity

### MIT Kerberos kinit (`kinit`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `kerberos_ticket_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_credential_check":{"required":["realm_ref"],"allowed":["realm_ref"],"types":{"realm_ref":"str"}}}`
- Adapter state: `inventory_import_only` — R10 normalizes supplied Kerberos/identity data; no live ticket acquisition is implemented.
- Operations: version_check, configured_credential_check; permissions: explicit user action and approved realm; no credential capture

### MIT Kerberos kvno (`kvno`)
- Executable: `not found on PATH`
- Expected version: `1.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `kerberos_service_ticket_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_service_ticket_check":{"required":["realm_ref","service_ref"],"allowed":["realm_ref","service_ref"],"types":{"realm_ref":"str","service_ref":"str"}}}`
- Adapter state: `inventory_import_only` — R10 normalizes supplied identity data; no live Kerberos service-ticket connector is implemented.
- Operations: version_check, configured_service_ticket_check; permissions: approved realm and service principal

### Samba samba-tool (`samba_tool`)
- Executable: `not found on PATH`
- Expected version: `4.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `samba_json_or_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"configured_read_only_domain_inventory":{"required":["domain_ref"],"allowed":["domain_ref"],"types":{"domain_ref":"str"}}}`
- Adapter state: `inventory_import_only` — R10 normalizes supplied AD exports; no live Samba/AD CLI connector is implemented.
- Operations: version_check, configured_read_only_domain_inventory; permissions: explicit domain authorization; read-only account

### Ghidra headless analyzer (`ghidra`)
- Executable: `not found on PATH`
- Expected version: `11.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `ghidra_headless_log_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_static_binary_analysis":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `discovery_only` — Ghidra is not launched; uploaded binaries are never executed and no headless analysis adapter is enabled.
- Operations: version_check, local_static_binary_analysis; permissions: local file access; uploaded binary never executed

### GNU Debugger (`gdb`)
- Executable: `not found on PATH`
- Expected version: `14.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `gdb_mi_or_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_binary_metadata":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `discovery_only` — GDB is not launched; debugging arbitrary binaries/processes is disabled.
- Operations: version_check, local_binary_metadata; permissions: debugging arbitrary processes disabled

### radare2 (`radare2`)
- Executable: `not found on PATH`
- Expected version: `5.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `radare2_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_static_binary_analysis":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `discovery_only` — radare2 is not launched; uploaded binaries are never executed.
- Operations: version_check, local_static_binary_analysis; permissions: unprivileged local user

### Rizin (`rizin`)
- Executable: `not found on PATH`
- Expected version: `0.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `rizin_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_static_binary_analysis":{"required":["path"],"allowed":["path"],"types":{"path":"str"}}}`
- Adapter state: `discovery_only` — Rizin is not launched; uploaded binaries are never executed.
- Operations: version_check, local_static_binary_analysis; permissions: unprivileged local user

### Ollama (`ollama`)
- Executable: `not found on PATH`
- Expected version: `0.x`; detected: `not detected`; compatibility: **not_installed**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **not_run**; Executable missing, dependency missing, or executable identity not verified.
- Output parser: `ollama_api_json_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `{"local_runtime_status":{"required":[],"allowed":[],"types":{}}}`
- Adapter state: `local_http_adapter` — R14 has a loopback HTTP analyst integration; live service/model inference was not tested.
- Operations: version_check, local_runtime_status, local_model_inventory; permissions: loopback-only by default; model inference is separately policy-gated

### OpenJDK Java runtime (`java`)
- Executable: `/usr/bin/java`
- Expected version: `17.x+`; detected: `openjdk version "21.0.12.1" 2026-08-18 | OpenJDK Runtime Environment (build 21.0.12.1+1-1-deb13u1-Debian)`; compatibility: **compatible**
- Platform: `compatible`; missing dependencies: `none`
- Safe test: **passed**; openjdk version "21.0.12.1" 2026-08-18 OpenJDK Runtime Environment (build 21.0.12.1+1-1-deb13u1-Debian) OpenJDK 64-Bit Server VM (build 21.0.12.1+1-1-deb13u1-Debian, mixed mode, sharing)
- Output parser: `java_version_text_v1`; error parser: `exit_and_stderr_v1`; timeout: 5s; limits: Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent
- Argument schema: `Fixed local diagnostic only; target operations require typed module-specific arguments`
- Adapter state: `discovery_only` — Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.
- Operations: version_check; permissions: unprivileged local user

## Remote CVE / certificate intelligence sources

| Source | Endpoint | Installed | Compatible | Tested | Failed | Status / exact reason |
|---|---|---|---|---|---|---|
| crt.sh Certificate Transparency search (`crt_sh`) | https://crt.sh/ | N/A | N/A | No | No | not_tested: R5 code contains a passive crt.sh lookup, but no outbound request, freshness or response-schema test was run in this environment. |
| OSV vulnerability API (`osv_api`) | https://api.osv.dev/v1/query | N/A | N/A | No | No | not_tested: No outbound network request is performed by local adapter discovery; endpoint reachability and live response schema require an explicitly configured network test. |
| NIST National Vulnerability Database API (`nvd_api`) | https://services.nvd.nist.gov/rest/json/cves/2.0 | N/A | N/A | No | No | not_tested: No outbound request or API-key validation was performed. |
| CISA Known Exploited Vulnerabilities catalog (`cisa_kev`) | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | N/A | N/A | No | No | not_tested: No outbound request or feed-signature/freshness validation was performed. |
| GitHub Security Advisories API (`github_advisories`) | https://api.github.com/advisories | N/A | N/A | No | No | not_tested: No outbound request or token validation was performed. |

## Interpretation
- `Installed` means PATH resolution succeeded on this host. It does not prove tool identity.
- `Compatible` requires an identifiable version and configured major-version policy. Unknown is not treated as compatible.
- `Tested` means the fixed, bounded local diagnostic returned exit code 0 and its output was parsed. It does not mean a target assessment ran.
- `Failed` includes wrong executable identity, incompatible version, version-probe failure/timeout/output overflow, or safe-test failure. Missing tools are listed separately.
- Remote sources remain `not_tested`; no outbound API/feed request or credential check was made.
- No packages were installed, updated, or removed.
