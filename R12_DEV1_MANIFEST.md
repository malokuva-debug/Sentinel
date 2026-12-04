# R12 DEV1 Manifest

- Version: 12.0.0-dev1
- Database schema: 12
- Base: SENTINEL AI R11 DEV1
- Backend module: `backend/app/code_security_r12.py`
- New API: 12 R12 routes for catalog, SAST/secrets, Git, dependencies, SBOM compare, binary, Docker-save image, firmware, history and SBOM listing
- Frontend: `frontend/src/CodeSecurityWorkspaceR12.tsx`; App navigation integration
- Migration: `r12_analyses`, `r12_sboms`
- Tests: `tests/test_code_security_r12.py`; previous R3–R11 suite retained
- Policy: uploaded source, binaries, container images and firmware are never executed or extracted to disk
- Explicit gaps: vulnerability advisory enrichment, full AST SAST, deep PE/ELF analysis, container layer CVEs, full firmware filesystem analysis, Ghidra/GDB/radare2 execution adapters, isolated fuzzing
