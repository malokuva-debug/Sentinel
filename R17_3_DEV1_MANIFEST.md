# SENTINEL AI R17.3 DEV1 — Source Manifest

- Version: `17.3.0-dev1`
- Baseline: R17.2 DEV1 (`SENTINEL_AI_R17_2_DEV1.zip`)
- Database schema: 19 (no new database migration required)
- Release classification: partial development checkpoint; not production-certified

## Included changes

- Expanded `backend/app/tool_registry.py` to 67 local adapter specifications and five separate remote intelligence source records.
- Per-adapter identity/version/platform/dependency metadata, supported operations, typed argument schema, output parser ID, error parser ID, safe test argv, timeout/resource limits and authorization notes.
- Bounded local safe diagnostics with executable identity checks, version compatibility, parsed output summaries and explicit failure states.
- `verify_executable()` / `require_verified_tool()` execution preflight; legacy R3 scanner and R17.2 R6 local dependency scans refuse missing, wrong-identity or incompatible executables before launching a target operation.
- Typed operation validation rejects unknown fields, malformed URL schemes/credentials, invalid host/domain syntax, unsafe SQL parameter identifiers, malformed opaque references and path traversal.
- R3 testssl parser now classifies explicit `NOT ok` output as a review-level TLS observation.
- `/api/r4/tools` returns safe diagnostic metadata and remote intelligence catalog; R4 Tool Manager displays compatibility, adapter state and exact not-tested source reasons.
- Existing privileged install profiles remain unchanged and bounded by the existing broker allowlist. Discovery does not install packages.
- New tests: `tests/test_operational_tool_registry.py`; updated R4 API assertions.
- Documentation: `docs/R17_3_OPERATIONAL_TOOL_INTEGRATION.md`, `docs/R17_3_COMPATIBILITY_MATRIX.md`, `docs/R17_3_TEST_REPORT.md`, `docs/reports/R17_3_tool_inventory.json`.

## Verification snapshot

- Host: Debian GNU/Linux 13 (trixie), Linux x86_64, kernel 6.18.57.
- 67 local adapters; 8 executable paths; 7 safe local diagnostics passed; 1 wrong executable identity; 58 missing; 1 Windows-only unsupported on Linux.
- 5 remote intelligence sources catalogued, none tested.
- 349 backend tests passed across 28 modules in isolated batches.
- Python compilation passed; 17 TS/TSX files syntax-transpiled with zero diagnostics.
- Full `npm run build` blocked by missing React/React DOM/Lucide/Vite dependencies; no network install attempted.
- ZIP integrity was verified after packaging; the adjacent `SENTINEL_AI_R17_3_DEV1.zip.sha256` sidecar contains the archive digest.

## Explicit non-claims

No target assessment, remote CVE/CT query, cloud/DB/LDAP/Kerberos/Kubernetes connection, wireless transmission, Ghidra/GDB/radare2 binary execution, Docker/Podman daemon operation, live Ollama inference, Kali/ARM64/Windows host certification or independent security review was performed. Several integrations remain discovery-only, inventory-only, command-builder-only or readiness catalog-only; exact state is in the compatibility matrix.
