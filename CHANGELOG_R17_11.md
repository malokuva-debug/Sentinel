# SENTINEL R17.11 — AI-era security toolchain snapshot

- Added upstream-verified release catalog for Trivy, Semgrep, OSV-Scanner, Syft, Grype, Cosign, garak, PyRIT and OpenSSF Scorecard.
- Added Cosign, Scorecard, garak and PyRIT entries to the local tool registry. Their only exposed operation is local version/help discovery.
- Added `GET /api/r4/toolchain/releases` and included release metadata in `GET /api/r4/tools`.
- Added regression coverage for release snapshot integrity and non-executable AI red-team catalog entries.
- No schema migration and no target-facing execution capability added.
- Frontend build remains blocked by unavailable npm registry DNS.
