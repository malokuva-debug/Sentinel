# SENTINEL R12 — Code Security and Reverse Engineering

**Release:** 12.0.0-dev1 · **Database schema:** 12 · **Classification:** development checkpoint

## Safety model

All R12 endpoints are project-scoped and require a current approved project authorization. Each analysis records the operator, input name, input SHA-256, result and timestamp. Analysis records and SBOM records are isolated by project. Input paths are checked for traversal, file/aggregate sizes are bounded, archive member paths are inspected without extraction, and secret-like values are redacted before results are stored. No uploaded source, binary, firmware or image is imported, executed, emulated, flashed or run in a container.

## Implemented

- **SAST/secret scan:** bounded source snapshots (up to 5,000 files, 2 MB per file, 25 MB total); rule-based detection for selected Python, TLS, SQL, CORS and common dangerous patterns; common token/private-key patterns; masked secret values; file hashes and line references. This is heuristic SAST, not a full AST or data-flow engine.
- **Dependencies:** parses requirements/constraints, package.json, go.mod, Cargo.toml and Maven pom.xml into an ecosystem inventory.
- **SBOM:** CycloneDX 1.5 JSON generation, project persistence and component/version comparison.
- **Git:** uploaded file snapshots, uploaded commit metadata and diff additions; reviews secret patterns, risky subjects, sensitive filenames and selected dangerous additions. No local git command is run and uploaded history is not cryptographically authenticated.
- **Binary:** bounded ELF and PE header metadata, architecture, selected security properties, section names and printable strings. Shared libraries are recognized as ELF files. Unknown formats receive a hash and strings-only report. String indicators are not equivalent to verified imports or symbols.
- **Containers:** Docker-save TAR manifest/config review, image tags, declared ports, environment metadata and root/unspecified user warning. Secret-like environment values are masked. Image layers are not extracted or package-scanned.
- **Firmware:** ZIP/TAR entry inventory, path traversal and link warnings, sensitive component filenames and size checks. No archive extraction or firmware execution.
- **Tool discovery:** reports availability of Semgrep, Gitleaks, Syft, Trivy, Grype, OSV-Scanner, Ghidra, GDB, radare2, readelf, objdump and related tools. Discovery does not mean the tool is integrated or executed.

## API

- `GET /api/r12/catalog`
- `POST /api/r12/projects/{id}/source/analyze`
- `POST /api/r12/projects/{id}/git/review`
- `POST /api/r12/projects/{id}/dependencies/scan`
- `POST /api/r12/projects/{id}/sbom/compare`
- `POST /api/r12/projects/{id}/binary/analyze`
- `POST /api/r12/projects/{id}/containers/analyze`
- `POST /api/r12/projects/{id}/firmware/analyze`
- `GET /api/r12/projects/{id}/analyses`
- `GET /api/r12/projects/{id}/analyses/{analysis_id}`
- `GET /api/r12/projects/{id}/sboms`

## Explicit limitations

- Advisory-feed/CVE matching and reliable outdated-package classification are not connected. Version inventory is not vulnerability status.
- Source rules are heuristic and do not provide full parser, AST, interprocedural or taint analysis across all listed languages.
- Git commit metadata and diffs are operator-supplied; commit signatures, repository graph and provenance are not verified.
- Docker layer package inventory, secret scanning inside every layer, image configuration policy checks beyond selected metadata and CVE enrichment are not complete.
- PE imports, Authenticode, ELF dynamic symbols/relocations and complete section parsing are not implemented. No full disassembler is embedded.
- Ghidra/GDB/radare2 are discovered only; no debugger or reverse-engineering project is automatically launched.
- Fuzzing, crash triage and isolated execution are not implemented. Do not fuzz uploaded binaries in the SENTINEL API process.
- Firmware filesystem carving (SquashFS/UBI/YAFFS/EXT), component extraction, outdated-library mapping and full secret scanning across filesystem contents are not implemented.
- No physical hardware, third-party tool, or production repository integration testing was performed.
- Full frontend typecheck and Vite build require React/Lucide dependencies, which were unavailable in the build environment.

## Verification

- `python -m compileall -q backend tests`
- `python -m unittest discover -s tests -q`
- OpenAPI schema generation and R12 route registration
- Frontend TSX/TS syntax transpilation

The test suite uses synthetic source, PE header, Docker-save, ZIP and TAR fixtures. It does not execute fixture binaries or contact external services.
