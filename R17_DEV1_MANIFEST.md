# SENTINEL AI R17 DEV1 — Release Candidate Manifest

- Version: 17.0.0-rc1
- Base: cumulative R16 DEV1 source archive; available R12 DEV1 historical checkpoint reviewed.
- Scope: final security, compatibility, reliability and release audit only; no unrelated feature expansion.
- Backend source changes: none to feature modules; installer and release packaging/documentation hardened.
- Runtime database and authorization-document data removed from source distribution.
- Installer creates private runtime directories, checks OS/architecture/disk, preserves or generates reviewer secret, installs dependencies and initializes schema.
- Release docs: R17 architecture, security model, security audit, installation, upgrade, troubleshooting and tool compatibility.
- Backend: 282/282 tests pass; Python compilation pass.
- Frontend: 16 TS/TSX files syntax-transpiled without syntax diagnostics; full typecheck/Vite build blocked by unavailable npm dependencies/network.
- Platform: Debian 13 x86_64 audit host only. Kali 2026.3/Rolling, ARM64, Windows and physical hardware are not validated.
- Release decision: source release candidate only; not production-certified.
