# SENTINEL AI R17 — Final Security Audit and Release Candidate

**Release status: RELEASE CANDIDATE — NOT PRODUCTION CERTIFIED**  
**Audited source baseline:** cumulative R16 DEV1 source, plus available R12 DEV1 archive as a historical checkpoint.  
**Audit host:** Debian GNU/Linux 13 (trixie), x86_64, Python 3.13.5, Node.js 22.16.0.  
**Audit date:** 2026-11-26.

## Executive result

The cumulative backend compiles and its full regression suite passes. The frontend source parses successfully with the installed TypeScript compiler's transpilation API. A full frontend typecheck and production build could not be completed because npm registry DNS/network access failed and React/Vite dependencies were not present. No real Kali 2026.3, Kali Rolling, ARM64, Windows, wireless hardware, external security tools, or Ollama host was available. Therefore this package is a source release candidate for controlled evaluation, not a production-ready binary release.

A populated but empty runtime SQLite database was present in the R16 source tree. It contained 0 rows in the inspected application tables. R17 removes the runtime `data/` database and authorization-document storage from the source archive. The installer now creates private runtime directories, preserves existing reviewer secrets, generates a reviewer secret when absent, checks architecture and free disk, and applies database migrations after dependencies are installed.

## Coverage and results

| Area | Result | Evidence / limitation |
|---|---|---|
| Cumulative source review | Partial pass | R16 tree inspected; R12 historical archive available. Original standalone R3 archive was not present in the audit workspace. |
| Python compilation | PASS | `python -m compileall -q backend tests` |
| Backend regression | PASS | 282/282 tests, 28.546 seconds |
| OpenAPI generation | Previously verified | R17 import generated 229 paths / 255 HTTP operations; R16 recorded 29 R16 paths / 31 methods. |
| Frontend syntax | PASS | 16 TS/TSX files transpiled; zero syntax diagnostics using TypeScript 5.7-compatible compiler API. |
| Frontend typecheck | BLOCKED | `tsc -b` fails because React, React DOM, lucide-react and JSX type declarations are not installed. |
| Frontend production build | BLOCKED | `npm install` failed with `EAI_AGAIN` resolving `registry.npmjs.org`; no production bundle generated. |
| Database migrations | PASS in prior R16 test record | Migration 16→17 and earlier migrations tested in R16 regression suite. R17 installer now invokes `init_db()` after dependency installation. |
| Backup / restore | PASS in regression suite | Existing R15/R16 tests; restore uses reviewer key, bounded upload, integrity/schema/FK/audit validation. |
| Installer | Syntax-reviewed only | `bash -n` available; full APT/network installation not run. |
| Kali 2026.3 / Rolling | NOT TESTED | Audit host is Debian 13, not Kali. |
| ARM64 | NOT TESTED | Audit host is x86_64. Installer accepts aarch64 but no ARM64 run was possible. |
| Windows / physical Wi-Fi / Bluetooth / SDR | NOT TESTED | No corresponding host or hardware. |
| Tool versions and live argument compatibility | PARTIAL | Runtime discovery exists; no external tool fleet was installed for execution-level validation. |
| Ollama live inference / model pull | NOT TESTED | No live Ollama service or model available. |
| Performance / scale | NOT CERTIFIED | Regression suite: 28.217 seconds; no representative large-asset, high-concurrency, or scan-output benchmark environment. Non-fatal SQLite ResourceWarnings remain in migration test fixtures. |

## Security observations

### Controls present in source

- FastAPI HTTP middleware restricts API requests to loopback peers and loopback Host values. Backend launcher binds to `127.0.0.1` and startup rejects root execution outside test mode.
- R15 session tokens are random bearer tokens stored as hashes; passwords use PBKDF2-HMAC-SHA256 with 310,000 rounds; sessions expire and can be revoked.
- R15 project membership and role checks protect R15 collaboration/reporting endpoints. R16 workflow endpoints reuse R15 membership and revalidate current project authorization.
- Authorization expiry/revocation checks gate current assessment execution. Reviewer approval is separate from operator identity for the original authorization flow.
- Process execution uses argument arrays and `create_subprocess_exec`, bounded timeouts/output and process-group cancellation in the shared runner.
- R7 HTTP inspection limits methods to GET/HEAD/OPTIONS, blocks request bodies, does not follow redirects, uses TLS verification and `trust_env=False`, applies response size limits and redacts sensitive headers/values.
- R12 uploads are bounded and analyzed as data; binaries are not executed. R15 evidence uploads are bounded, stored under generated names and hash-checked on download.
- R16 plugins are signed declarative manifests only; third-party code is not loaded or executed.
- R16 worker credentials are hashed, short leases are used, project assignments are checked, and worker dispatch is restricted to read-only workflow types.
- Local audit records use a hash chain and append-only SQLite triggers. This is tamper-evident, not immutable against a host administrator.

### Release-blocking / material limitations

1. **Legacy API authorization:** R3–R14 endpoints predate R15 user sessions and many rely on the loopback-only service boundary plus per-feature reviewer/authorization checks rather than per-user session authentication. This is not equivalent to authenticated multi-user isolation. Do not expose the API beyond the local host or treat loopback as an identity boundary.
2. **WebSocket authorization:** legacy R4 job and scan WebSockets are not protected by R15 session authorization. The R4 stream checks loopback peer and job existence only. This must be redesigned before multi-user or remote deployment.
3. **SSRF / DNS rebinding:** R7 checks DNS-resolved address classes before making a separate HTTP client request. The subsequent client resolution is not pinned to the validated address; DNS rebinding/TOCTOU is therefore not conclusively prevented. Keep R7 inspection limited to explicitly approved assets and a controlled network until a resolver-pinning transport is implemented and tested.
4. **R4/R5/R6/R7/R8/R9/R10/R11/R12/R13/R14 legacy routes:** not every route is consistently protected by R15 project membership. Some older modules rely on local-only deployment, reviewer headers or authorization-document scope. This needs a systematic endpoint migration before multi-user exposure.
5. **Plugin isolation:** R16 has no executable plugin runtime or OS/container sandbox. Signed manifests are metadata, not a sandbox.
6. **Worker isolation:** R16 workers are same-host/loopback development capability, not remote mTLS workers or isolated execution nodes.
7. **Audit immutability:** a privileged host administrator can modify the SQLite database or remove triggers. Use protected external log shipping / immutable storage for production evidence.
8. **File upload coverage:** endpoint-specific size checks exist, but there is no single global multipart request-size limit, malware scanning pipeline, or comprehensive content-type/magic validation across every upload class.
9. **Authentication hardening:** login has no demonstrated rate limiting, MFA, SSO, or account lockout. R15 is a local account model.
10. **Deployment:** installer does not create a managed systemd application service, HA database, TLS reverse proxy, remote access configuration, or production secret manager. Do not deploy remotely.

## Test-specific assessment

- Authentication: R15 bootstrap/login/session/revocation covered by regression tests. Brute-force rate limiting and MFA are not implemented/verified.
- Authorization bypass and project scope: R15/R16 role, membership, project authorization and revocation checks have regression coverage. Legacy routes remain a separate boundary.
- Expired/revoked authorization: tested in the existing scope and R16 workflow tests; no live external engagement integration.
- Reviewer/operator separation: covered in authorization and validation tests; legacy free-text operator labels are not a cryptographic identity.
- API/command injection: SQL parameters and shell-free process adapters are used in reviewed paths; no comprehensive dynamic fuzz campaign was performed.
- Path traversal: evidence and artifact downloads enforce resolved-root containment; archive analysis lists paths without extracting. No full dynamic fuzz campaign was performed.
- SSRF: R7 restricts target host and address classes but DNS rebinding is unresolved as described above.
- WebSockets: loopback restriction exists; authenticated user binding is absent on legacy job/scan streams.
- Secret leakage: redaction helpers and prompt-injection controls have regression coverage; no dedicated whole-repository commercial secret scanner was available. Runtime secrets/database were excluded from this source package.
- Prompt injection: R14 tests cover injection handling and citation allowlisting. Claim correctness cannot be proven by citation filtering alone.
- Plugin isolation: execution is disabled; there is no executable plugin sandbox to test.

## Tool compatibility

SENTINEL reports installed tools using runtime PATH discovery. This audit environment did not contain a representative Kali toolchain, so the following remain discovery-only / not version-validated here: nmap, whatweb, subfinder, httpx, wafw00f, nuclei, testssl.sh, zap, mitmproxy, iw, bluetoothctl, rtl_sdr, Ghidra, GDB, radare2, syft, trivy, grype, semgrep, gitleaks, osv-scanner, checkov, cloud CLIs, Docker/Podman/Kubernetes clients. A listed adapter or UI catalog is not proof that a tool is installed or that a command succeeds on a particular release.

## Release decision

**Approved as a development/source release candidate only. Not approved as a production release.** The backend test suite passes, but production frontend build, Kali/ARM64 validation, authenticated legacy API/WebSocket migration, DNS-rebinding-resistant SSRF handling, and real installer/tool/hardware testing remain outstanding.
