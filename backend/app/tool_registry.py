"""Operational, evidence-based local tool registry.

Discovery is not execution authorization. The registry only runs fixed, safe local
self-tests (normally a version/client diagnostic) and never accepts arbitrary argv.
Target operations remain behind module adapters and the R17.2 authorization gate.
"""
from __future__ import annotations
import json, os, platform, re, shutil, time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Optional
from .probe import bounded_probe, ProbeTimeout, ProbeOutputLimit

@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    category: str
    description: str
    executable: str
    expected_version: str
    package: Optional[str]
    install_source: str = 'Kali/Debian/Ubuntu official repository; verify package provenance'
    required_permissions: str = 'unprivileged local user'
    dependencies: tuple[str, ...] = ()
    supported_os: tuple[str, ...] = ('Linux',)
    operations: tuple[str, ...] = ('version_check',)
    argument_schema: str = 'Fixed local diagnostic only; target operations require typed module-specific arguments'
    version_args: tuple[str, ...] = ('--version',)
    safe_test_args: tuple[str, ...] = ('--version',)
    identity_pattern: str = ''
    output_parser: str = 'version_text_v1'
    error_parser: str = 'exit_and_stderr_v1'
    timeout_seconds: int = 5
    resource_limits: str = 'Safe diagnostic <=8s/8KiB; operation must use the module-specific bounded runner; no arbitrary shell; OS isolation is adapter-dependent'
    authorization: str = 'Not required for local version/self-test; target operations require R17.2 project scope and approval'
    safe_test_description: str = 'Run fixed version/client diagnostic; no target contacted'


def _s(id,name,category,description,exe,ver,package,**kw):
    return ToolSpec(id,name,category,description,exe,ver,package,**kw)

SPECS = (
 # Reconnaissance and DNS/certificate utilities
 _s('nmap','Nmap','recon','TCP service discovery and service fingerprinting','nmap','7.x','nmap',timeout_seconds=150,resource_limits='150s; 2MiB output; top 100 TCP ports; T2; version-light; bounded retries; no shell',operations=('version_check','authorized_tcp_discovery'),required_permissions='unprivileged for TCP connect; raw scan features require elevated capability',argument_schema='target: one scoped hostname/IP; fixed conservative profile; no caller flags'),
 _s('subfinder','ProjectDiscovery Subfinder','recon','Passive subdomain enumeration','subfinder','2.x','subfinder',timeout_seconds=90,resource_limits='90s; 2MiB output; max-time 3m and DNS timeout 5s; passive only',operations=('version_check','passive_subdomain_enumeration'),argument_schema='domain: validated in-scope DNS name'),
 _s('amass','OWASP Amass','recon','Asset and subdomain intelligence','amass','4.x','amass',operations=('version_check','passive_enum'),argument_schema='domain: validated in-scope DNS name'),
 _s('assetfinder','assetfinder','recon','Passive domain discovery','assetfinder','0.x',None,operations=('version_check','passive_subdomain_enumeration'),version_args=('-h',),safe_test_args=('-h',),identity_pattern=r'assetfinder|usage'),
 _s('dnsx','ProjectDiscovery dnsx','recon','DNS resolution and record observations','dnsx','1.x','dnsx',operations=('version_check','scoped_dns_query')),
 _s('dig','ISC BIND dig','recon','DNS query utility','dig','9.x','bind9-dnsutils',version_args=('-v',),safe_test_args=('-v',),operations=('version_check','localhost_dns_test'),argument_schema='Fixed localhost lookup for self-test; scoped DNS name for operations'),
 _s('host','BIND host','recon','DNS lookup utility','host','9.x','bind9-dnsutils',version_args=('-V',),safe_test_args=('-V',),operations=('version_check','localhost_dns_test')),
 _s('nslookup','nslookup','recon','DNS lookup utility','nslookup','9.x','dnsutils',version_args=('-version',),safe_test_args=('-version',),operations=('version_check','localhost_dns_test')),
 _s('getent','GNU libc getent','recon','Local name service lookup','getent','2.x','libc-bin',version_args=('--version',),safe_test_args=('ahosts','localhost'),operations=('version_check','localhost_dns_test'),identity_pattern=r'getent|GNU libc'),
 _s('whois','WHOIS client','recon','WHOIS registration lookup','whois','5.x','whois',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','authorized_whois'),argument_schema='domain: validated in-scope domain'),
 _s('openssl','OpenSSL','recon','TLS and certificate inspection utility','openssl','3.x','openssl',version_args=('version',),safe_test_args=('version',),operations=('version_check','local_certificate_parse','authorized_tls_metadata')),
 # Web assessment
 _s('whatweb','WhatWeb','web','Low-aggression web technology fingerprinting','whatweb','0.6.x','whatweb',timeout_seconds=90,resource_limits='90s; 2MiB output; aggression 1; authorized URL only',operations=('version_check','authorized_low_aggression_http_fingerprint'),argument_schema='url: HTTP(S), validated scope and SSRF-pinned transport required'),
 _s('httpx','ProjectDiscovery httpx','web','HTTP metadata and TLS observations','httpx','1.x','httpx-toolkit',timeout_seconds=90,resource_limits='90s; 2MiB output; rate-limited; timeout 8s; retries 0',operations=('version_check','authorized_http_metadata'),identity_pattern=r'projectdiscovery|httpx version|httpx v?1\.'),
 _s('wafw00f','WAFW00F','web','Web application firewall fingerprinting','wafw00f','2.x','wafw00f',timeout_seconds=90,resource_limits='90s; 2MiB output; one explicitly authorized URL',operations=('version_check','authorized_waf_fingerprint')),
 _s('testssl','testssl.sh','web','TLS configuration inspection','testssl.sh','3.x',None,timeout_seconds=180,resource_limits='180s; 2MiB output; fast profile; authorized host only',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','authorized_tls_assessment'),identity_pattern=r'testssl'),
 _s('zap','OWASP ZAP Baseline','web','Passive ZAP baseline assessment','zap-baseline.py','2.x',None,timeout_seconds=240,resource_limits='240s; 2MiB output; passive baseline; no active attack rules',dependencies=('java',),operations=('version_check','authorized_passive_baseline'),required_permissions='unprivileged; Java runtime required',identity_pattern=r'zap|zaproxy|usage'),
 _s('zap_cli','OWASP ZAP daemon/CLI','web','ZAP API/daemon integration; not enabled without configured local daemon','zap.sh','2.x',None,dependencies=('java',),version_args=('-version',),safe_test_args=('-version',),operations=('version_check','configured_local_daemon_health'),identity_pattern=r'zap|zaproxy'),
 _s('mitmproxy','mitmproxy','web','Explicitly configured proxy capture/analysis','mitmdump','10.x+','mitmproxy',timeout_seconds=180,resource_limits='180s; 2MiB diagnostic output; explicit loopback bind; no transparent mode',operations=('version_check','local_addon_validation'),argument_schema='No transparent interception; explicit local proxy configuration and project approval required'),
 _s('nuclei','Nuclei','web','Reviewed non-intrusive template checks','nuclei','3.x','nuclei',timeout_seconds=240,resource_limits='240s; 2MiB output; concurrency 1; rate capped; curated local templates; no interactsh',operations=('version_check','curated_template_scan'),argument_schema='URL: in-scope HTTPS/HTTP URL; fixed local reviewed templates only'),
 _s('nikto','Nikto','web','HTTP server security checks','nikto','2.x','nikto',operations=('version_check','authorized_http_assessment'),argument_schema='URL: explicitly scoped HTTP(S) target; bounded timeout and rate'),
 # Vulnerability intelligence and supply chain
 _s('osv_scanner','OSV-Scanner','vulnerability','Local dependency lockfile vulnerability analysis','osv-scanner','1.x','osv-scanner',timeout_seconds=180,resource_limits='180s; 2MiB output; exact approved local lockfile; no shell',operations=('version_check','local_lockfile_scan'),argument_schema='path: existing project-local lockfile; no remote target'),
 _s('trivy','Trivy','vulnerability','Filesystem, dependency and configuration scanning','trivy','0.x','trivy',timeout_seconds=180,resource_limits='180s; 2MiB output; exact approved local workspace; filesystem scanners only',operations=('version_check','local_filesystem_scan'),argument_schema='path: existing project-local directory; image/network operations separately gated'),
 _s('grype','Grype','vulnerability','Local SBOM/package vulnerability matching','grype','0.x','grype',operations=('version_check','local_sbom_scan')),
 _s('syft','Syft','supply_chain','Local SBOM generation','syft','1.x','syft',operations=('version_check','local_sbom_generation')),
 _s('gitleaks','Gitleaks','code_security','Local repository secret scanning with redacted findings','gitleaks','8.x','gitleaks',operations=('version_check','local_repository_scan')),
 _s('semgrep','Semgrep','code_security','Static application security testing','semgrep','1.x','semgrep',operations=('version_check','local_sast_scan')),
 _s('checkov','Checkov','code_security','Infrastructure-as-code static checks','checkov','3.x','checkov',operations=('version_check','local_iac_scan')),
 _s('gvm_cli','Greenbone gvm-cli','vulnerability','Greenbone management protocol client','gvm-cli','22.x+','gvm-tools',timeout_seconds=300,resource_limits='300s; 8MiB XML cap; exact pre-created single-asset task only',operations=('version_check','configured_exact_asset_task'),required_permissions='configured local GVM socket; separate reviewer approval'),
 _s('lynis','Lynis','infrastructure','Local host security audit','lynis','3.x','lynis',operations=('version_check','authorized_local_host_audit'),required_permissions='unprivileged partial audit; root-only checks unavailable'),
 # Infrastructure / platform
 _s('docker','Docker CLI','infrastructure','Container runtime client inventory','docker','20.x+','docker.io',operations=('version_check','read_only_daemon_inventory'),required_permissions='docker socket access is effectively root; never grant by default'),
 _s('podman','Podman','infrastructure','Daemonless container runtime inventory','podman','4.x+','podman',operations=('version_check','read_only_local_inventory')),
 _s('kubectl','Kubernetes kubectl','infrastructure','Kubernetes context and read-only inventory','kubectl','1.x','kubernetes-client',version_args=('version','--client','-o=json'),safe_test_args=('version','--client','-o=json'),operations=('version_check','read_only_context_inventory'),required_permissions='reviewed kubeconfig; project-bound read-only RBAC'),
 _s('helm','Helm','infrastructure','Kubernetes package metadata','helm','3.x','helm',operations=('version_check','local_chart_inspection')),
 _s('systemctl','systemd systemctl','infrastructure','Local Linux service inventory','systemctl','252.x+','systemd',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_service_inventory')),
 _s('dpkg_query','dpkg-query','infrastructure','Local Debian package inventory','dpkg-query','1.x','dpkg',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_package_inventory')),
 _s('rpm','RPM','infrastructure','Local RPM package inventory','rpm','4.x','rpm',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_package_inventory')),
 _s('ufw','Uncomplicated Firewall','infrastructure','Read-only local firewall status','ufw','0.x','ufw',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_firewall_status')),
 _s('firewall_cmd','firewalld firewall-cmd','infrastructure','Read-only local firewalld status','firewall-cmd','1.x','firewalld',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_firewall_status')),
 _s('auditctl','Linux audit userspace','infrastructure','Read-only audit subsystem status','auditctl','3.x','auditd',version_args=('-v',),safe_test_args=('-v',),operations=('version_check','read_only_audit_status'),required_permissions='some status operations require CAP_AUDIT_CONTROL; no policy changes'),
 _s('iproute2_ip','iproute2 ip','infrastructure','Read-only network interface and route inventory','ip','6.x','iproute2',version_args=('-Version',),safe_test_args=('-Version',),operations=('version_check','read_only_interface_inventory')),
 _s('ss','iproute2 ss','infrastructure','Read-only socket inventory','ss','6.x','iproute2',version_args=('-V',),safe_test_args=('-V',),operations=('version_check','read_only_socket_inventory')),
 _s('powershell_legacy','Windows PowerShell','infrastructure','Read-only Windows host audit runtime','powershell.exe','5.x',None,supported_os=('Windows',),version_args=('-NoLogo','-NoProfile','-NonInteractive','-Command','$PSVersionTable.PSVersion.ToString()'),safe_test_args=('-NoLogo','-NoProfile','-NonInteractive','-Command','$PSVersionTable.PSVersion.ToString()'),operations=('version_check','read_only_windows_inventory')),
 _s('powershell','PowerShell','infrastructure','Read-only Windows host audit runtime','pwsh','7.x','powershell',supported_os=('Windows','Linux','Darwin'),version_args=('-NoLogo','-NoProfile','-NonInteractive','-Command','$PSVersionTable.PSVersion.ToString()'),safe_test_args=('-NoLogo','-NoProfile','-NonInteractive','-Command','$PSVersionTable.PSVersion.ToString()'),operations=('version_check','read_only_windows_inventory')),
 _s('psql','PostgreSQL client','database','Database connectivity and configuration inspection','psql','14.x','postgresql-client',operations=('version_check','configured_read_only_connection'),required_permissions='dedicated read-only database account'),
 _s('mysql','MySQL/MariaDB client','database','Database client and read-only metadata inspection','mysql','8.x+','default-mysql-client',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','configured_read_only_connection'),required_permissions='dedicated read-only database account'),
 _s('mongosh','MongoDB Shell','database','MongoDB read-only metadata inspection','mongosh','2.x','mongodb-mongosh',operations=('version_check','configured_read_only_connection'),required_permissions='dedicated read-only database account'),
 _s('sqlite3','SQLite CLI','database','Local SQLite metadata and integrity checks','sqlite3','3.x','sqlite3',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_local_db_integrity'),required_permissions='filesystem permission to selected local database'),
 _s('redis_cli','Redis CLI','database','Read-only Redis server metadata when explicitly configured','redis-cli','6.x','redis-tools',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','configured_read_only_info'),required_permissions='explicit endpoint and read-only ACL account'),
 _s('sqlmap','sqlmap','database','SQL injection assessment; active requests are disabled by default','sqlmap','1.x','sqlmap',operations=('version_check','authorized_non_destructive_probe'),required_permissions='explicit target authorization and separate reviewer approval',argument_schema='Target URL and parameter must be exact in-scope; safe technique profile only'),
 # Wireless inventory; no transmit/injection operations
 _s('iw','iw','wireless','Read-only Linux wireless interface inventory','iw','5.x','iw',version_args=('--version',),safe_test_args=('help',),operations=('version_check','read_only_interface_inventory'),required_permissions='unprivileged; some interface metadata may require netlink permissions'),
 _s('iwconfig','wireless-tools iwconfig','wireless','Legacy wireless interface inventory','iwconfig','30.x','wireless-tools',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_interface_inventory')),
 _s('hciconfig','BlueZ hciconfig','wireless','Legacy Bluetooth controller inventory','hciconfig','5.x','bluez',version_args=('-h',),safe_test_args=('-h',),operations=('version_check','read_only_controller_inventory')),
 _s('bluez','BlueZ tools','wireless','BlueZ command-line utilities (bluetoothctl required for controller inventory)','bluetoothctl','5.x','bluez',dependencies=('dbus-daemon',),version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_controller_inventory'),required_permissions='local BlueZ D-Bus; no pairing, advertising or RF transmit'),
 _s('bluetoothctl','BlueZ bluetoothctl','wireless','Bluetooth controller and paired-device inventory','bluetoothctl','5.x','bluez',dependencies=('dbus-daemon',),version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_controller_inventory'),required_permissions='local BlueZ D-Bus; no pairing, advertising or RF transmit'),
 _s('lsusb','usbutils lsusb','wireless','Local USB hardware inventory','lsusb','1.x','usbutils',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_hardware_inventory')),
 _s('lspci','pciutils lspci','wireless','Local PCI hardware inventory','lspci','3.x','pciutils',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','read_only_hardware_inventory')),
 # Identity / directory
 _s('ldapsearch','OpenLDAP ldapsearch','identity','LDAP read-only directory query client','ldapsearch','2.x','ldap-utils',version_args=('-VV',),safe_test_args=('-VV',),operations=('version_check','configured_read_only_ldap_query'),required_permissions='explicit LDAP URI and read-only bind identity; TLS validation'),
 _s('ldapwhoami','OpenLDAP ldapwhoami','identity','LDAP bind identity verification','ldapwhoami','2.x','ldap-utils',version_args=('-VV',),safe_test_args=('-VV',),operations=('version_check','configured_identity_check'),required_permissions='explicit LDAP URI and read-only bind identity'),
 _s('kinit','MIT Kerberos kinit','identity','Kerberos ticket acquisition utility','kinit','1.x','krb5-user',version_args=('-V',),safe_test_args=('-V',),operations=('version_check','configured_credential_check'),required_permissions='explicit user action and approved realm; no credential capture'),
 _s('kvno','MIT Kerberos kvno','identity','Kerberos service-ticket inspection','kvno','1.x','krb5-user',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','configured_service_ticket_check'),required_permissions='approved realm and service principal'),
 _s('samba_tool','Samba samba-tool','identity','Active Directory-compatible directory inventory','samba-tool','4.x','samba-common-bin',version_args=('--version',),safe_test_args=('--version',),operations=('version_check','configured_read_only_domain_inventory'),required_permissions='explicit domain authorization; read-only account'),
 # Binary reverse engineering
 _s('ghidra','Ghidra headless analyzer','code_security','Headless static binary analysis; never executes analyzed binary','analyzeHeadless','11.x',None,version_args=('-help',),safe_test_args=('-help',),operations=('version_check','local_static_binary_analysis'),required_permissions='local file access; uploaded binary never executed',identity_pattern=r'ghidra|analyzeheadless|usage'),
 _s('gdb','GNU Debugger','code_security','Static/debugger tooling; untrusted binaries are not run','gdb','14.x','gdb',operations=('version_check','local_binary_metadata'),required_permissions='debugging arbitrary processes disabled'),
 _s('radare2','radare2','code_security','Static binary inspection framework','r2','5.x','radare2',version_args=('-v',),safe_test_args=('-v',),operations=('version_check','local_static_binary_analysis')),
 _s('rizin','Rizin','code_security','Static binary inspection framework','rz','0.x','rizin',version_args=('-v',),safe_test_args=('-v',),operations=('version_check','local_static_binary_analysis')),
 # Local AI
 _s('ollama','Ollama','ai','Local model runtime','ollama','0.x',None,version_args=('--version',),safe_test_args=('--version',),operations=('version_check','local_runtime_status','local_model_inventory'),required_permissions='loopback-only by default; model inference is separately policy-gated'),
 # Modern supply-chain, CI/CD and AI security tools. Discovery only; no execution adapter is implied.
 _s('cosign','Sigstore Cosign','supply_chain','Verify artifact signatures and attestations','cosign','3.x',None,version_args=('version',),safe_test_args=('version',),identity_pattern=r'cosign',operations=('version_check',),install_source='Official Sigstore immutable release; verify checksum and Sigstore bundle before installation'),
 _s('scorecard','OpenSSF Scorecard','code_security','Assess open-source repository security practices','scorecard','5.x',None,version_args=('--version',),safe_test_args=('--version',),identity_pattern=r'scorecard',operations=('version_check',),install_source='Official OpenSSF immutable release; verify provenance before installation'),
 _s('garak','NVIDIA garak','ai','LLM vulnerability scanner and safety probe framework','garak','0.x',None,version_args=('--version',),safe_test_args=('--version',),identity_pattern=r'garak',operations=('version_check',),install_source='Official NVIDIA garak release; install in a dedicated isolated environment'),
 _s('pyrit','Microsoft PyRIT','ai','Generative AI red-team framework and assessment workbench','pyrit','1.x',None,version_args=('--help',),safe_test_args=('--help',),identity_pattern=r'pyrit',operations=('version_check',),install_source='Official Microsoft PyRIT release; install in a dedicated isolated environment'),
 _s('java','OpenJDK Java runtime','dependency','Java runtime dependency for OWASP ZAP','java','17.x+','default-jre',version_args=('-version',),safe_test_args=('-version',),operations=('version_check',)),
)
# Upstream release snapshot reviewed on 2026-11-30. This is release metadata, not
# a claim that the executable is installed, tested, or safe for every environment.
VERIFIED_RELEASES = (
 {'tool_id':'trivy','name':'Trivy','version':'0.76.2','released':'2026-11-05','source':'https://github.com/aquasecurity/trivy/releases/tag/v0.76.2','signature_status':'GitHub release signature verified upstream','purpose':'Filesystem, dependency, secret and IaC scanning','integration_state':'existing_registry; local filesystem adapter; runtime scan not revalidated in this checkpoint'},
 {'tool_id':'semgrep','name':'Semgrep','version':'1.187.0','released':'2026-11-24','source':'https://github.com/semgrep/semgrep/releases/tag/v1.187.0','signature_status':'Upstream immutable release record','purpose':'SAST and data-flow analysis','integration_state':'registry_only; execution adapter not enabled'},
 {'tool_id':'osv_scanner','name':'OSV-Scanner','version':'2.7.1','released':'2026-11-09','source':'https://github.com/google/osv-scanner/releases/tag/v2.7.1','signature_status':'GitHub release signature verified upstream','purpose':'Dependency and lockfile vulnerability scanning','integration_state':'existing_registry; local lockfile adapter; runtime scan not revalidated in this checkpoint'},
 {'tool_id':'syft','name':'Syft','version':'1.57.2','released':'2026-11-16','source':'https://github.com/anchore/syft/releases/tag/v1.57.2','signature_status':'GitHub release signature verified upstream; release checksums and attestation published','purpose':'SBOM generation and package cataloguing','integration_state':'registry_only; execution adapter not enabled'},
 {'tool_id':'grype','name':'Grype','version':'0.122.1','released':'2026-11-18','source':'https://github.com/anchore/grype/releases/tag/v0.122.1','signature_status':'GitHub release signature verified upstream','purpose':'SBOM and package vulnerability matching','integration_state':'registry_only; execution adapter not enabled'},
 {'tool_id':'cosign','name':'Sigstore Cosign','version':'3.1.6','released':'2026-11-25','source':'https://github.com/sigstore/cosign/releases/tag/v3.1.6','signature_status':'Immutable release; tag and GitHub release signature verified upstream','purpose':'Artifact signature and attestation verification','integration_state':'new_registry_entry; discovery only'},
 {'tool_id':'garak','name':'NVIDIA garak','version':'0.17.1','released':'2026-10-16','source':'https://github.com/NVIDIA/garak/releases/tag/v0.17.1','signature_status':'Release commit signed with verified committer signature','purpose':'LLM vulnerability probing and safety evaluation','integration_state':'new_registry_entry; discovery only; no model probes executed'},
 {'tool_id':'pyrit','name':'Microsoft PyRIT','version':'1.2.1','released':'2026-11-18','source':'https://github.com/microsoft/PyRIT/releases/tag/v1.2.1','signature_status':'Upstream release record; packaging-only patch','purpose':'Generative AI red-team scenarios, scoring and repeatable assessments','integration_state':'catalogue_only; not installed or wired to execution'},
)

CANDIDATE_RELEASES = (
 {'tool_id':'scorecard','name':'OpenSSF Scorecard','observed_version':'5.7.0','observed_date':'2026-11-18','source':'https://www.sechot.net/releases','upstream_release_url':'https://github.com/ossf/scorecard/releases/tag/v5.7.0','verification_status':'third_party_tracker_observed_upstream_tag_not_independently_verified','purpose':'Repository supply-chain and security-practice posture'},
)

BY_ID={x.id:x for x in SPECS}
PROFILES={
 # These are explicit, broker-allowlisted install profiles only. Discovery groups
 # are not installation lists and never trigger package installation.
 'core': {'name':'Core diagnostics','tools':['nmap','iw','bluez']},
 'web': {'name':'Web assessment','tools':['whatweb','httpx','wafw00f']},
 'recon': {'name':'Passive reconnaissance','tools':['subfinder']},
 'vulnerability': {'name':'Reviewed vulnerability checks','tools':['nuclei']},
 'containers': {'name':'Container security prerequisites','tools':['docker','podman']},
 'local-ai': {'name':'Local AI runtime','tools':['ollama']},
}


INTELLIGENCE_SOURCES = (
 {'id':'crt_sh','name':'crt.sh Certificate Transparency search','endpoint':'https://crt.sh/','authentication':'none','operations':['passive_certificate_transparency_lookup'],'safe_test':'not_run','status':'not_tested','reason':'R5 code contains a passive crt.sh lookup, but no outbound request, freshness or response-schema test was run in this environment.'},
 {'id':'osv_api','name':'OSV vulnerability API','endpoint':'https://api.osv.dev/v1/query','authentication':'none for public queries','operations':['package_version_vulnerability_lookup','lockfile_batch_query'],'safe_test':'not_run','status':'not_tested','reason':'No outbound network request is performed by local adapter discovery; endpoint reachability and live response schema require an explicitly configured network test.'},
 {'id':'nvd_api','name':'NIST National Vulnerability Database API','endpoint':'https://services.nvd.nist.gov/rest/json/cves/2.0','authentication':'optional API key for higher rate limits','operations':['CVE_lookup','CPE_match_lookup'],'safe_test':'not_run','status':'not_tested','reason':'No outbound request or API-key validation was performed.'},
 {'id':'cisa_kev','name':'CISA Known Exploited Vulnerabilities catalog','endpoint':'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','authentication':'none','operations':['catalog_sync','CVE_presence_lookup'],'safe_test':'not_run','status':'not_tested','reason':'No outbound request or feed-signature/freshness validation was performed.'},
 {'id':'github_advisories','name':'GitHub Security Advisories API','endpoint':'https://api.github.com/advisories','authentication':'token recommended for rate limits','operations':['ecosystem_advisory_lookup'],'safe_test':'not_run','status':'not_tested','reason':'No outbound request or token validation was performed.'},
)


_OUTPUT_PARSERS = {
 'nmap':'nmap_text_v1','subfinder':'newline_domain_list_v1','amass':'amass_json_or_text_v1','assetfinder':'newline_domain_list_v1','dnsx':'dnsx_jsonl_v1','dig':'dns_text_v1','host':'dns_text_v1','nslookup':'dns_text_v1','getent':'nss_lookup_text_v1','whois':'whois_record_text_v1','openssl':'openssl_text_or_x509_v1',
 'whatweb':'whatweb_plugin_text_v1','httpx':'projectdiscovery_httpx_jsonl_v1','wafw00f':'wafw00f_text_v1','testssl':'testssl_text_v1','zap':'zap_baseline_json_v1','zap_cli':'zap_api_json_v1','mitmproxy':'mitmproxy_event_json_v1','nuclei':'nuclei_jsonl_v1','nikto':'nikto_text_v1',
 'osv_scanner':'osv_scanner_json_v1','trivy':'trivy_json_v1','grype':'grype_json_v1','syft':'cyclonedx_or_spdx_json_v1','gitleaks':'gitleaks_json_v1','semgrep':'semgrep_json_v1','checkov':'checkov_json_v1','gvm_cli':'greenbone_gmp_xml_v1','lynis':'lynis_report_v1',
 'docker':'docker_client_json_v1','podman':'podman_json_v1','kubectl':'kubernetes_json_v1','helm':'helm_yaml_or_json_v1','ldapsearch':'ldif_v1','ldapwhoami':'ldap_identity_text_v1','kinit':'kerberos_ticket_text_v1','kvno':'kerberos_service_ticket_text_v1','samba_tool':'samba_json_or_text_v1',
 'ghidra':'ghidra_headless_log_v1','gdb':'gdb_mi_or_text_v1','radare2':'radare2_json_v1','rizin':'rizin_json_v1','ollama':'ollama_api_json_v1','psql':'postgres_catalog_json_v1','mysql':'mysql_json_or_table_v1','mongosh':'mongodb_json_v1','sqlmap':'sqlmap_json_or_text_v1',
 'iw':'iw_text_v1','iwconfig':'iwconfig_text_v1','hciconfig':'hciconfig_text_v1','bluetoothctl':'bluez_text_v1','bluez':'bluez_text_v1','powershell':'powershell_convertto_json_v1','powershell_legacy':'powershell_convertto_json_v1',
 'systemctl':'systemd_service_list_text_v1','dpkg_query':'dpkg_package_list_text_v1','rpm':'rpm_package_list_text_v1','ufw':'ufw_status_text_v1','firewall_cmd':'firewalld_status_text_v1','auditctl':'linux_audit_status_text_v1','iproute2_ip':'iproute2_inventory_text_v1','ss':'socket_inventory_text_v1','sqlite3':'sqlite_integrity_text_v1','redis_cli':'redis_info_text_v1','lsusb':'lsusb_inventory_text_v1','lspci':'lspci_inventory_text_v1','java':'java_version_text_v1'
}

_ADAPTER_IMPLEMENTATION = {
 'nmap':('legacy_module_adapter','R3 scanner has a fixed Nmap argument profile and text parser; live scan is not part of the safe local self-test.'),
 'subfinder':('legacy_module_adapter','R3 scanner has a passive subdomain command profile and result normalizer; target execution requires project scope.'),
 'whatweb':('legacy_module_adapter','R3 scanner has a low-aggression command profile and observation normalizer.'),
 'httpx':('legacy_module_adapter','R3 scanner expects ProjectDiscovery httpx; executable identity must be verified because Python HTTPX installs a conflicting command name.'),
 'wafw00f':('legacy_module_adapter','R3 scanner has a fixed command profile and observation normalizer.'),
 'testssl':('legacy_module_adapter','R3 scanner has a bounded TLS assessment profile and text parser.'),
 'zap':('legacy_module_adapter','R3 scanner has a passive baseline profile and JSON parser; Java is a required dependency.'),
 'nuclei':('legacy_module_adapter','R3 scanner uses the reviewed local template directory, fixed rate/timeout flags and JSONL parser.'),
 'osv_scanner':('unified_execution_adapter','R6 parser and R17.2 unified local lockfile scan adapter; safe self-test is version-only.'),
 'trivy':('unified_execution_adapter','R6 parser and R17.2 unified local filesystem/dependency scan adapter; safe self-test is version-only.'),
 'gvm_cli':('command_builder_only','R6 has an exact-host pre-created-task builder and GMP parser; live Greenbone server/socket is not configured or tested.'),
 'nikto':('command_builder_only','R6 command builder/parser exists; no live target run is performed by this registry.'),
 'lynis':('command_builder_only','R6 catalog explicitly disables host-wide Lynis execution in the current release.'),
 'iw':('read_only_inventory_adapter','R9 reads interface/driver capabilities; no radio mode change or transmission.'),
 'bluetoothctl':('read_only_inventory_adapter','R9 reads controller inventory and cached device properties; no pairing or transmission.'),
 'bluez':('read_only_inventory_adapter','Alias for BlueZ controller inventory; no pairing or RF operation.'),
 'docker':('readiness_catalog_only','R8 describes read-only Docker inventory requirements; daemon integration is not implemented.'),
 'podman':('readiness_catalog_only','R8 describes Podman readiness; live runtime integration is not implemented.'),
 'kubectl':('readiness_catalog_only','R8 describes Kubernetes readiness; no cluster context is contacted by safe test.'),
 'ldapsearch':('inventory_import_only','R10 normalizes supplied AD/identity exports; no live LDAP CLI connector is implemented.'),
 'ldapwhoami':('inventory_import_only','R10 normalizes supplied identity exports; no live LDAP CLI connector is implemented.'),
 'kinit':('inventory_import_only','R10 normalizes supplied Kerberos/identity data; no live ticket acquisition is implemented.'),
 'kvno':('inventory_import_only','R10 normalizes supplied identity data; no live Kerberos service-ticket connector is implemented.'),
 'samba_tool':('inventory_import_only','R10 normalizes supplied AD exports; no live Samba/AD CLI connector is implemented.'),
 'gitleaks':('built_in_static_analysis','R12 has its own bounded secret-pattern scanner; Gitleaks executable is not wired to R12 execution.'),
 'semgrep':('built_in_static_analysis','R12 has built-in source rules; Semgrep executable is not wired to R12 execution.'),
 'checkov':('built_in_static_analysis','R12 has built-in manifest/configuration checks; Checkov executable is not wired to R12 execution.'),
 'ghidra':('discovery_only','Ghidra is not launched; uploaded binaries are never executed and no headless analysis adapter is enabled.'),
 'gdb':('discovery_only','GDB is not launched; debugging arbitrary binaries/processes is disabled.'),
 'radare2':('discovery_only','radare2 is not launched; uploaded binaries are never executed.'),
 'rizin':('discovery_only','Rizin is not launched; uploaded binaries are never executed.'),
 'mitmproxy':('addon_only','A local addon source file exists; managed proxy lifecycle, certificate setup and browser integration are not implemented.'),
 'ollama':('local_http_adapter','R14 has a loopback HTTP analyst integration; live service/model inference was not tested.'),
 'cosign':('discovery_only','Signature/attestation verification is catalogued; no artifact is verified by the registry discovery endpoint.'),
 'scorecard':('discovery_only','Repository posture assessment is catalogued; no repository scan is run by local discovery.'),
 'garak':('discovery_only','LLM probe framework is catalogued; model probing is not run by local discovery and requires a dedicated isolated assessment adapter.'),
 'pyrit':('discovery_only','PyRIT is catalogued as an AI red-team framework; no target/model configuration or attack scenario is executed.'),
 'psql':('discovery_only','No database assessment connector is implemented; credentialed access is not attempted.'),
 'mysql':('discovery_only','No database assessment connector is implemented; credentialed access is not attempted.'),
 'mongosh':('discovery_only','No database assessment connector is implemented; credentialed access is not attempted.'),
 'sqlmap':('discovery_only','No sqlmap execution adapter is enabled; active SQL injection tests require a separately reviewed design.'),
}


def _version(path: str, args: tuple[str,...]=('--version',)) -> tuple[str|None,int|None]:
    if not os.path.isabs(path) or not os.path.isfile(path) or not os.access(path,os.X_OK): return None,126
    try:
        output,rc=bounded_probe([path,*args],timeout=5,max_output_bytes=8192)
        first=output.strip().splitlines()
        return (' | '.join(x.strip() for x in first[:2])[:300] if first else None,rc)
    except ProbeTimeout: return None,124
    except ProbeOutputLimit: return None,125
    except OSError: return None,126


def _compatibility(expected: str, version: str|None) -> str:
    if not version: return 'unknown'
    expected_major=re.match(r'^(\d+)',expected)
    found=re.search(r'(?<!\d)(\d+)\.(\d+)',version)
    if not expected_major or not found: return 'unknown'
    major=int(found.group(1)); wanted=int(expected_major.group(1))
    return ('compatible' if major>=wanted else 'incompatible') if expected.endswith('+') else ('compatible' if major==wanted else 'incompatible')


def _identity_ok(spec: ToolSpec, output: str|None) -> bool:
    if not spec.identity_pattern: return True
    return bool(output and re.search(spec.identity_pattern,output,re.I))


def _safe_test(spec: ToolSpec, path: str) -> dict:
    if not spec.safe_test_args:
        return {'status':'unsupported','reason':'No safe local self-test is defined; no target operation was attempted.'}
    try:
        output,rc=bounded_probe([path,*spec.safe_test_args],timeout=min(8,spec.timeout_seconds),max_output_bytes=8192)
        parsed={'format':'text','line_count':len(output.splitlines()),'summary':' '.join(output.strip().split())[:300]}
        if output.lstrip().startswith(('{','[')):
            try:
                doc=json.loads(output); parsed={'format':'json','top_level_type':type(doc).__name__,'keys':list(doc)[:30] if isinstance(doc,dict) else None}
            except (ValueError,TypeError):
                return {'status':'malformed_output','exit_code':rc,'parsed_output':{'format':'malformed_json','summary':' '.join(output.strip().split())[:300]},'error':{'kind':'malformed_output','exit_code':rc,'message':'Safe diagnostic returned malformed JSON.'}}
        if not output.strip():
            return {'status':'malformed_output','exit_code':rc,'parsed_output':parsed,'error':{'kind':'malformed_output','exit_code':rc,'message':'Safe diagnostic returned empty output.'}}
        if rc!=0:
            return {'status':'failed','exit_code':rc,'parsed_output':parsed,'error':_parse_error(output,rc)}
        return {'status':'passed','exit_code':rc,'parsed_output':parsed,'output_bytes':len(output.encode('utf-8'))}
    except ProbeTimeout:
        return {'status':'timeout','reason':f'Safe local test exceeded {min(8,spec.timeout_seconds)} seconds.'}
    except ProbeOutputLimit:
        return {'status':'output_limit','reason':'Safe local test exceeded 8KiB output cap.'}
    except FileNotFoundError:
        return {'status':'failed','reason':'Executable disappeared after discovery.'}
    except Exception as exc:
        return {'status':'failed','reason':type(exc).__name__}


def _parse_error(output: str, rc: int) -> dict:
    text=' '.join((output or '').strip().split())
    low=text.lower()
    kind='malformed_output' if any(x in low for x in ('invalid json','malformed json','unexpected end of json')) else 'dependency_missing' if any(x in low for x in ('not found','no such file','cannot find')) else 'permission_denied' if any(x in low for x in ('permission denied','operation not permitted')) else 'invalid_arguments' if any(x in low for x in ('usage:','unknown option','invalid option')) else 'tool_error'
    return {'kind':kind,'exit_code':rc,'message':text[-500:]}


def _discover_one(spec: ToolSpec, run_tests: bool=True) -> dict:
    os_name=platform.system()
    platform_status='compatible' if os_name in spec.supported_os else 'unsupported_platform'
    path=shutil.which(spec.executable) if platform_status=='compatible' else None
    version,rc=_version(path,spec.version_args) if path else (None,None)
    missing=[dep for dep in spec.dependencies if not shutil.which(dep)]
    identity_ok=_identity_ok(spec,version)
    compatibility='not_installed' if not path else _compatibility(spec.expected_version,version)
    if path and not identity_ok: compatibility='wrong_executable_identity'
    if not path: status='missing' if platform_status=='compatible' else 'unsupported_platform'
    elif missing: status='dependency_missing'
    elif rc in (124,125): status='version_check_timeout' if rc==124 else 'version_output_limit'
    elif not identity_ok: status='wrong_executable_identity'
    elif rc not in (0,1): status='version_check_failed'
    elif compatibility=='incompatible': status='incompatible_version'
    elif compatibility=='unknown': status='version_unverified'
    else: status='detected_version_compatible'
    test=_safe_test(spec,path) if path and run_tests and not missing and identity_ok else ({'status':'not_run','reason':'Executable missing, dependency missing, or executable identity not verified.'} if run_tests else {'status':'not_run','reason':'Safe tests disabled for this discovery call.'})
    if status=='detected_version_compatible' and test['status']=='passed': status='operational_test_passed'
    elif status=='detected_version_compatible' and test['status'] not in ('not_run','unsupported'): status='operational_test_failed'
    install_source=spec.install_source if spec.package else 'Official upstream release or vendor repository; manual provenance verification required'
    adapter_state,adapter_notes=_ADAPTER_IMPLEMENTATION.get(spec.id,('discovery_only','Only executable discovery and fixed safe local diagnostics are implemented; no target operation is claimed.'))
    output_parser=_OUTPUT_PARSERS.get(spec.id,spec.output_parser)
    schema_doc={op:{'required':list(v['required']),'allowed':list(v['allowed']),'types':{k:t.__name__ for k,t in v['types'].items()}} for op,v in _OPERATION_SCHEMAS.get(spec.id,{}).items()}
    schema_description=json.dumps(schema_doc,separators=(',',':')) if schema_doc else spec.argument_schema
    return {**asdict(spec),'install_source':install_source,'dependencies':list(spec.dependencies),'supported_os':list(spec.supported_os),'operations':list(spec.operations),'executable_path':path,'installed_version':version,'version_exit_code':rc,'platform_status':platform_status,'missing_dependencies':missing,'compatibility_status':compatibility,'safe_test':test,'tested':test['status']=='passed','output_parser':output_parser,'argument_schema':schema_description,'health_status':status,'adapter_implementation_status':adapter_state,'adapter_notes':adapter_notes,'available':bool(path),'last_health_check':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}


def verify_executable(tool_id: str) -> dict:
    """Perform version/identity preflight immediately before a module operation."""
    spec=BY_ID.get(tool_id)
    if not spec: raise ValueError('Unknown tool adapter.')
    os_name=platform.system()
    if os_name not in spec.supported_os:
        return {'tool_id':tool_id,'status':'unsupported_platform','available':False,'reason':f'{os_name} is not in supported OS list {spec.supported_os}.'}
    path=shutil.which(spec.executable)
    if not path: return {'tool_id':tool_id,'status':'missing','available':False,'reason':f'{spec.executable} is not installed on PATH.'}
    missing=[dep for dep in spec.dependencies if not shutil.which(dep)]
    if missing: return {'tool_id':tool_id,'status':'dependency_missing','available':True,'path':path,'missing_dependencies':missing,'reason':'Required dependency is missing.'}
    version,rc=_version(path,spec.version_args)
    if not _identity_ok(spec,version): return {'tool_id':tool_id,'status':'wrong_executable_identity','available':True,'path':path,'version':version,'reason':'Executable name resolved, but product identity did not match.'}
    if rc not in (0,1): return {'tool_id':tool_id,'status':'version_check_failed','available':True,'path':path,'version':version,'exit_code':rc,'reason':'Version probe failed, timed out or exceeded its output limit.'}
    compatibility=_compatibility(spec.expected_version,version)
    if compatibility!='compatible': return {'tool_id':tool_id,'status':'incompatible_or_unverified_version','available':True,'path':path,'version':version,'compatibility':compatibility,'reason':'Version did not satisfy the adapter compatibility policy.'}
    return {'tool_id':tool_id,'status':'verified','available':True,'path':path,'version':version,'compatibility':compatibility}


def require_verified_tool(tool_id: str) -> dict:
    result=verify_executable(tool_id)
    if result['status']!='verified':
        raise RuntimeError(f"Tool preflight refused {tool_id}: {result.get('reason','verification failed')}")
    return result


def discover_tools(run_tests: bool=True) -> list[dict]:
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(lambda spec:_discover_one(spec,run_tests),SPECS))


def profile_catalog() -> list[dict]:
    return [{'id':k,'name':v['name'],'tools':v['tools']} for k,v in PROFILES.items()]


def intelligence_sources() -> list[dict]:
    return [dict(x) for x in INTELLIGENCE_SOURCES]

def verified_release_catalog() -> list[dict]:
    """Return upstream release snapshots without implying local installation or execution."""
    return [dict(item) for item in VERIFIED_RELEASES]

def candidate_release_catalog() -> list[dict]:
    """Return version observations that still need upstream confirmation."""
    return [dict(item) for item in CANDIDATE_RELEASES]


_OPERATION_SCHEMAS = {
 'dnsx': {'scoped_dns_query': {'required':('domain',),'allowed':('domain',),'types':{'domain':str}}},
 'dig': {'scoped_dns_query': {'required':('domain',),'allowed':('domain',),'types':{'domain':str}}},
 'host': {'localhost_dns_test': {'required':(),'allowed':(),'types':{} }},
 'nslookup': {'localhost_dns_test': {'required':(),'allowed':(),'types':{} }},
 'whois': {'authorized_whois': {'required':('domain',),'allowed':('domain',),'types':{'domain':str}}},
 'openssl': {'authorized_tls_metadata': {'required':('host',),'allowed':('host',),'types':{'host':str}}},
 'gvm_cli': {'configured_exact_asset_task': {'required':('target',),'allowed':('target',),'types':{'target':str}}},
 'ghidra': {'local_static_binary_analysis': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'gdb': {'local_binary_metadata': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'radare2': {'local_static_binary_analysis': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'rizin': {'local_static_binary_analysis': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'nmap': {'authorized_tcp_discovery': {'required':('target',),'allowed':('target',),'types':{'target':str}}},
 'subfinder': {'passive_subdomain_enumeration': {'required':('domain',),'allowed':('domain',),'types':{'domain':str}}},
 'amass': {'passive_enum': {'required':('domain',),'allowed':('domain',),'types':{'domain':str}}},
 'assetfinder': {'passive_subdomain_enumeration': {'required':('domain',),'allowed':('domain',),'types':{'domain':str}}},
 'whatweb': {'authorized_low_aggression_http_fingerprint': {'required':('url',),'allowed':('url',),'types':{'url':str}}},
 'httpx': {'authorized_http_metadata': {'required':('url',),'allowed':('url',),'types':{'url':str}}},
 'wafw00f': {'authorized_waf_fingerprint': {'required':('url',),'allowed':('url',),'types':{'url':str}}},
 'testssl': {'authorized_tls_assessment': {'required':('host',),'allowed':('host',),'types':{'host':str}}},
 'zap': {'authorized_passive_baseline': {'required':('url',),'allowed':('url',),'types':{'url':str}}},
 'nuclei': {'curated_template_scan': {'required':('url',),'allowed':('url',),'types':{'url':str}}},
 'nikto': {'authorized_http_assessment': {'required':('url',),'allowed':('url',),'types':{'url':str}}},
 'grype': {'local_sbom_scan': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'syft': {'local_sbom_generation': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'gitleaks': {'local_repository_scan': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'semgrep': {'local_sast_scan': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'checkov': {'local_iac_scan': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'osv_scanner': {'local_lockfile_scan': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'trivy': {'local_filesystem_scan': {'required':('path',),'allowed':('path',),'types':{'path':str}}},
 'sqlmap': {'authorized_non_destructive_probe': {'required':('url','parameter'),'allowed':('url','parameter'),'types':{'url':str,'parameter':str}}},
 'ldapsearch': {'configured_read_only_ldap_query': {'required':('connection_ref','base_dn'),'allowed':('connection_ref','base_dn'),'types':{'connection_ref':str,'base_dn':str}}},
 'ldapwhoami': {'configured_identity_check': {'required':('connection_ref',),'allowed':('connection_ref',),'types':{'connection_ref':str}}},
 'kinit': {'configured_credential_check': {'required':('realm_ref',),'allowed':('realm_ref',),'types':{'realm_ref':str}}},
 'kvno': {'configured_service_ticket_check': {'required':('realm_ref','service_ref'),'allowed':('realm_ref','service_ref'),'types':{'realm_ref':str,'service_ref':str}}},
 'samba_tool': {'configured_read_only_domain_inventory': {'required':('domain_ref',),'allowed':('domain_ref',),'types':{'domain_ref':str}}},
 'psql': {'configured_read_only_connection': {'required':('connection_ref',),'allowed':('connection_ref',),'types':{'connection_ref':str}}},
 'mysql': {'configured_read_only_connection': {'required':('connection_ref',),'allowed':('connection_ref',),'types':{'connection_ref':str}}},
 'mongosh': {'configured_read_only_connection': {'required':('connection_ref',),'allowed':('connection_ref',),'types':{'connection_ref':str}}},
 'redis_cli': {'configured_read_only_info': {'required':('connection_ref',),'allowed':('connection_ref',),'types':{'connection_ref':str}}},
 'kubectl': {'read_only_context_inventory': {'required':('context_ref',),'allowed':('context_ref',),'types':{'context_ref':str}}},
 'docker': {'read_only_daemon_inventory': {'required':('connection_ref',),'allowed':('connection_ref',),'types':{'connection_ref':str}}},
 'podman': {'read_only_local_inventory': {'required':(),'allowed':(),'types':{}}},
 'ollama': {'local_runtime_status': {'required':(),'allowed':(),'types':{}}},
}

def validate_operation(tool_id: str, operation: str, arguments: dict) -> dict:
    """Validate a typed adapter request; never converts user data into argv or shell text."""
    from urllib.parse import urlsplit
    import ipaddress
    spec=BY_ID.get(tool_id)
    if not spec: raise ValueError('Unknown tool adapter.')
    if operation not in spec.operations or operation=='version_check': raise ValueError('Operation is not exposed by this adapter.')
    if not isinstance(arguments,dict) or len(arguments)>16: raise ValueError('Arguments must be a bounded object.')
    schema=_OPERATION_SCHEMAS.get(tool_id,{}).get(operation,{'required':(),'allowed':(),'types':{}})
    if set(arguments)-set(schema['allowed']): raise ValueError('Unexpected adapter argument.')
    if set(schema['required'])-set(arguments): raise ValueError('Required adapter argument is missing.')
    for key,value in arguments.items():
        if not isinstance(key,str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,31}',key): raise ValueError('Invalid argument key.')
        expected=schema['types'].get(key)
        if expected and not isinstance(value,expected): raise ValueError(f'Invalid type for {key}.')
        if isinstance(value,str) and (not value or len(value)>2048 or any(ord(c)<32 for c in value)): raise ValueError('Invalid argument value.')
        if not isinstance(value,(str,int,bool,list,dict,type(None))): raise ValueError('Unsupported argument type.')
    for key in ('url',):
        if key in arguments:
            u=urlsplit(arguments[key])
            if u.scheme not in ('http','https') or not u.hostname or u.username or u.password: raise ValueError('URL must be an HTTP(S) URL without embedded credentials.')
    for key in ('target','host','domain','parameter','base_dn','connection_ref','realm_ref','service_ref','context_ref','domain_ref'):
        if key in arguments and (not arguments[key].strip() or len(arguments[key])>1024): raise ValueError(f'Invalid {key}.')
    for key in ('connection_ref','realm_ref','service_ref','context_ref','domain_ref'):
        if key in arguments and not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',arguments[key]): raise ValueError(f'Invalid opaque reference for {key}.')
    if 'parameter' in arguments and not re.fullmatch(r'[A-Za-z0-9_.\-\[\]]{1,128}',arguments['parameter']): raise ValueError('Invalid SQL parameter identifier.')
    if 'path' in arguments:
        from pathlib import PurePath, PureWindowsPath
        if '..' in PurePath(arguments['path']).parts or '..' in PureWindowsPath(arguments['path']).parts or arguments['path'].startswith('~'): raise ValueError('Path traversal or home expansion is not allowed.')
    for host_key in ('target','host','domain'):
      if host_key in arguments:
        target=arguments[host_key]
        try: ipaddress.ip_address(target)
        except ValueError:
            if not re.fullmatch(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?',target): raise ValueError(f'{host_key} must be a hostname or IP address.')
    return {'tool_id':tool_id,'operation':operation,'validated':True,'authorization_required':True,'authorization_note':spec.authorization,'execution':'must use the module-specific fixed-argument adapter; no arbitrary argv accepted'}
