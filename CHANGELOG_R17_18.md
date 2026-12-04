# R17.18 DEV1 — 2026-12-02

- Revised the autonomous infrastructure profile to v2 and bound acceptance to the expanded module map, invalidating older R17.17 acceptance digests.
- Added exact-asset database evidence correlation for R8 profiles, service observations, R8 observations and R6 findings; no database login or credentials.
- Added exact-asset identity/directory evidence correlation for R10 principals, groups, resources, edges and findings; no live provider query.
- Added local Windows/Linux host posture execution for a Windows-host asset only when its identifier exactly matches the local SENTINEL host.
- Added local-only Docker/Podman inventory for container assets with exact host and runtime metadata.
- Updated the existing autonomous workspace catalogue, acceptance phrase and report milestone to identify R17.18 while retaining existing API route compatibility.
- No schema migration. No exploit payloads, credential attempts, persistence, stealth, configuration mutation or data extraction.
