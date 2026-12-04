# SENTINEL AI R4 architecture

## Runtime layout

- **React / TypeScript / Vite / Tailwind CSS / Lucide**: local UI only; no direct privileged operations.
- **FastAPI**: binds to `127.0.0.1:8765`; middleware rejects non-loopback peers and unexpected Host headers. Startup rejects effective UID 0 except under explicit test mode.
- **SQLite**: R3 schema is retained. R4 adds a shared `assets` inventory and `evidence` store; approved target registration promotes the exact host into scoped inventory, and scanner findings link to asset, scan and SHA-256 evidence. R3 targets are backfilled with `scope_status=legacy`, not assumed authorized. Existing reviewer-approved wireless records are backfilled only while their parent authorization remains approved and unexpired. Ordered, checksum-verified migrations add job, tool-health and artifact tables. Every connection enables foreign-key enforcement. SQLite operations are exposed through async functions and executed in worker threads.
- **Job engine**: bounded in-memory queue backed by persistent job rows. A process restart marks unfinished jobs failed rather than silently replaying privileged work. WebSockets stream output; cancellation is propagated to the package broker.
- **Tool registry**: immutable source-controlled tool specifications; user input selects a profile ID, never an executable or package string. Version checks use executable paths resolved from PATH and bounded probes.
- **Privileged broker**: optional root-owned Unix-socket daemon. It supports only repository refresh and install/update of a fixed package allowlist, validates configured APT source domains, uses argument arrays and a noninteractive APT invocation, caps output/time, and terminates the process group when the API cancels or disconnects. Socket access is restricted to the `sentinel` group. No general command execution is exposed.
- **Audit**: append-only SQLite triggers plus SHA-256 hash chaining. This is tamper-evident against ordinary application access, not immutable against a host administrator who can replace the database file.

## Trust boundaries

Assessment actions continue to use the R3 exact-host authorization workflow and reviewer approval. Package management is a separate local administrative operation with an explicit confirmation phrase; it does not grant assessment authorization. AI is not an authorization actor. The frontend and API must run as a non-root `sentinel` user.

## Job data

`jobs` stores kind, state, input metadata, result/error, timestamps and progress. `assets` stores normalized asset identity, provenance, scope status and JSON attributes. `evidence` links an observation to an asset, scan and finding, stores bounded content and a SHA-256 digest. `job_artifacts` stores path, media type and SHA-256 for bounded job logs. Job events are streamed on `/api/r4/jobs/{id}/events`.

## Migrations

- v1: baseline R3 tables.
- v2: R3 query indexes.
- v3: tamper-evident audit chain and append-only triggers.
- v4: shared assets/evidence, R3 target/finding/wireless backfill, jobs, tool-health history, artifact metadata and indexes.

Migration names/checksums are validated at startup; mismatch aborts startup rather than attempting an unsafe automatic repair.

## R5 additive asset intelligence

Migration 5 adds `assessment_projects`, `project_assets`, `asset_relationships`, `discovery_snapshots`, and `asset_changes`. The `assets` table remains the single shared inventory record store. Project-specific context belongs to the join/relationship tables; snapshots store a bounded JSON inventory representation for deterministic diffs. R5 DEV1 exposes local project, asset, relationship, graph data, snapshot and export endpoints. Active discovery adapter execution is not part of this checkpoint.
