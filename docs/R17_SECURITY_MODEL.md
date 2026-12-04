# R17 Security Model and Deployment Boundary

SENTINEL AI is a local-first assessment workbench. The supported deployment boundary in this release candidate is a single trusted Linux desktop user, with the API bound to loopback and the backend running unprivileged. This boundary is not a substitute for user authentication on every endpoint.

## Trust boundaries

- Browser UI → loopback FastAPI API.
- FastAPI → SQLite and private runtime data directory.
- FastAPI → Ollama loopback service.
- FastAPI → shell-free tool adapters and restricted privileged broker.
- Human reviewer → authorization decisions and sensitive restore/approval operations.
- R15 session → project membership and role-checked collaboration endpoints.
- R16 worker token + lease → constrained read-only worker dispatch.

## Required deployment controls

- Never bind the API to a LAN/public interface or put it behind a remote proxy in this release.
- Run as a dedicated unprivileged OS account; do not run the API as root.
- Keep `data/`, `data/reviewer.env`, authorization documents, evidence and backups owner-only.
- Keep the reviewer secret separate from operator identities and protect its backup.
- Install the privileged broker only if needed; its fixed package allowlist and trusted APT source check do not make arbitrary root execution safe.
- Back up the complete runtime data directory and test restore before upgrades.
- Do not treat local audit triggers as immutable evidence storage.
- Do not enable active plugin execution or remote workers; neither is implemented.

## Known boundary gaps

Older R3–R14 APIs and WebSockets are not uniformly protected by R15 user sessions. R7 hostname validation has a DNS rebinding/TOCTOU gap because the validated address is not pinned to the actual HTTP connection. No production multi-user or remote deployment is supported until these are fixed and independently tested.
