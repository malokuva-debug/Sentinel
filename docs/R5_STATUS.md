# SENTINEL R5 Status — Development 1

## Verified
- Migration 5 additive project/asset graph schema.
- Strict exact authorization scope binding.
- Canonical identifier handling for domain, IP and CIDR.
- Global typed asset deduplication and project association.
- Relationship API requires both endpoints to belong to same project.
- Snapshot new/removed/changed inventory comparisons.
- Export JSON endpoint.
- Recon Workspace frontend wired into main navigation.
- Existing R3/R4 endpoints retained.
- Python compilation and full tests passed (62/62).
- TypeScript transpile syntax passed for App, ReconWorkspace and R4Console.

## Not yet delivered in R5 DEV1
- Passive DNS and certificate transparency connectors.
- Active recon adapters for Nmap/Subfinder/Amass/Katana/RustScan/httpx. This milestone deliberately does not execute live discovery.
- Interactive visual graph (current graph API/UI is a tabular relationship view).
- Scheduled/continuous inventory checks.
- Project editing/deletion and operator role assignments.
- Full frontend production bundle/typecheck and Kali 2026.3 validation.

This is an honest Development checkpoint, not an R5 complete release.
