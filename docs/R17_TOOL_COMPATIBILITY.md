# SENTINEL Tool Compatibility

The current point-in-time tool verification is maintained in:

- [`R17_3_COMPATIBILITY_MATRIX.md`](R17_3_COMPATIBILITY_MATRIX.md) — per-tool Installed / Compatible / Tested / Failed matrix and exact diagnostic reasons.
- [`R17_3_OPERATIONAL_TOOL_INTEGRATION.md`](R17_3_OPERATIONAL_TOOL_INTEGRATION.md) — adapter architecture, implementation states, operation boundaries and remaining gaps.
- [`reports/R17_3_tool_inventory.json`](reports/R17_3_tool_inventory.json) — machine-readable PATH, version, dependency, safe-test and adapter observations.

Executable presence is not equivalent to a verified integration. The registry checks product identity, version, dependencies and a fixed bounded local diagnostic. It does not contact assessment targets. Remote intelligence sources and hardware/cluster/cloud services are reported separately and are not marked operational without explicit verification.

The current DEV1 matrix was captured on Debian GNU/Linux 13 (trixie), x86_64. It is not a Kali 2026.3 Rolling or ARM64 compatibility certification. No packages are installed automatically by tool discovery.
