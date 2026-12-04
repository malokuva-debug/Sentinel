# SENTINEL AI R17 Test Report

Date: 2026-11-26  
Host: Debian 13.3 x86_64, Linux 6.18.57, Python 3.13.5, Node.js 22.16.0, global TypeScript compiler available.

## Passed

| Check | Result |
|---|---|
| Python compileall (`backend`, `tests`) | PASS |
| Full backend unittest discovery | PASS — 282 tests, 28.217 seconds |
| Fresh SQLite initialization | PASS — integrity `ok`, schema version 17 |
| OpenAPI import/schema generation | PASS — 229 paths, 255 HTTP operations |
| Frontend TS/TSX syntax transpilation | PASS — 16 files, 0 syntax diagnostics |
| Installer/launcher/broker shell syntax | PASS (`bash -n`) |
| Static secret-pattern scan | PASS — no matches |
| Source runtime-data exclusion | PASS — source contains only `data/README.txt` placeholder |

## Failed / blocked / warnings

- Full frontend typecheck (`tsc -b`) is BLOCKED because dependencies and React JSX type declarations are not installed. Reported errors begin with missing `react`, `react-dom`, `lucide-react`, and `react/jsx-runtime`; downstream JSX/implicit-any errors are consequences of missing type packages and cannot be treated as confirmed code defects.
- `npm install --no-audit --no-fund` failed with `EAI_AGAIN` resolving `registry.npmjs.org`. Vite production build was therefore not run.
- Backend tests emit non-fatal `ResourceWarning` messages for SQLite connections in migration test fixtures. All 282 tests pass; warnings should be cleaned up in a later test-fixture maintenance change.
- Installer was syntax-checked but not executed against APT or a clean Kali install. No network access to validate actual installation.
- No real Kali 2026.3/Rolling, ARM64, Windows, GPU, Wi-Fi/Bluetooth/SDR, external security tools or Ollama was available.
- No production-scale asset/scan/concurrency benchmark was performed. The 27.464-second regression-suite duration is not a performance certification.

## Security test coverage

The existing 282-test regression suite includes scope validation, process runner behavior, privilege broker constraints, migration and audit integrity, scanner evidence, web-security safe-method behavior, wireless permissions, R5/R6/R7/R8/R9/R10/R11/R12/R13/R14/R15/R16 functional and API tests, workflow authorization revalidation, worker leases, plugin signature rejection, webhook replay rejection, backup/restore, and prompt-injection/redaction checks.

Not comprehensively covered by this environment: live fuzzing of every API field, dynamic browser/CSRF testing, external scanner interoperability, network DNS rebinding, every upload format's malware/content validation, large-scale concurrency, remote-worker isolation, executable plugin sandboxing (not implemented), and remote/multi-user WebSocket authorization.

## R17.1 continuation verification
- Added four security-boundary tests; isolated run: 4/4 PASS.
- Full regression suite reported **286 tests, OK** (35.566 seconds) with non-fatal SQLite unclosed-connection ResourceWarnings. The test runner process did not terminate cleanly before the outer timeout after printing the successful summary; this is recorded as a process-shutdown limitation, not silently reported as a clean runner exit.
- Python compilation: PASS.
- OpenAPI: 229 paths / 255 operations.
- Frontend typecheck attempted with global TypeScript; blocked by absent `react`, `react-dom`, `react/jsx-runtime`, and `lucide-react` packages/types. Full Vite build remains unverified.
