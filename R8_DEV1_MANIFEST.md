# R8 DEV1 Manifest

- Base: SENTINEL AI R7 DEV1 archive inspected in full.
- Database schema: migration 8, additive; preserves R3–R7 schema and data.
- Backend: `backend/app/infrastructure_r8.py`, R8 routes in `backend/app/main.py`.
- Frontend: `frontend/src/InfrastructureWorkspace.tsx`, integrated into `App.tsx`.
- Tests: `tests/test_infrastructure_r8.py`, `tests/test_r8_api.py`, updated schema restore/migration assertions.
- Documentation: `docs/R8_NETWORK_INFRASTRUCTURE_SECURITY.md`.
- Security defaults: exact linked project assets; currently approved/unexpired authorization; TCP connect only; curated port allowlist; no credentials; no configuration writes.
- Integrations not live in DEV1: Docker/Podman runtime queries, Kubernetes API queries, cloud APIs, complete Windows/Linux hardening, UDP/DNSSEC, protocol-native service checks.
- Build limitations: frontend dependencies are not present in the build environment; a complete TypeScript/Vite production build has not been verified.
- Runtime limitations: no physical Kali/Windows/cloud/container environment validation has been performed.
