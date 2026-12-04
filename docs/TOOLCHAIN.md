# R4 toolchain and runtime

## Application stack
- React 18, TypeScript, Vite, Tailwind CSS and Lucide React.
- FastAPI, Pydantic and HTTPX.
- SQLite through Python's standard `sqlite3` module with async-facing operations delegated to worker threads.
- WebSockets for assessment and background-job progress/output.
- Ollama as an optional local inference service; the model is an analyst, not an authorization actor or autonomous tool runner.

## Kali/Debian host dependencies
- Python 3, venv/pip, Node.js 20+, npm, system build tools.
- Optional local tools discovered dynamically: Nmap, Subfinder, WhatWeb, ProjectDiscovery httpx, WAFW00F, testssl.sh, OWASP ZAP, Nuclei, iw, BlueZ, Docker, Podman and Ollama.
- Tool discovery does not assume paths. It resolves executables through PATH and runs bounded argument-array version checks.
- Official APT packages are preferred. Upstream-only tools are not installed by remote shell scripts; they are reported as requiring a separately verified installation.

## Selectable profiles

Profiles are declared in `backend/app/tool_registry.py`. The UI submits a profile ID, not package names. The optional privileged broker maps those IDs to a compiled package allowlist and only uses configured, recognized Kali/Debian/Ubuntu APT sources. Profiles may contain upstream-only tools; those are returned as unsupported/manual instead of being silently treated as installed.

## Scanner execution

Existing R3 scanner adapters are preserved. `backend/app/process_runner.py` uses `create_subprocess_exec`, argument arrays, resolved executable paths, no stdin, sanitized PATH/environment, output limits, timeouts, process-group cleanup and Linux rlimits. No user input is concatenated into shell commands.

## Verification

The test suite covers runtime fixtures, tool registry validation, missing dependencies, job queue behavior, broker allowlists, process cancellation/timeouts/output caps, database migrations/backup/restore, API loopback/root checks, authorization scope and wireless identifier validation. Real Kali, ARM64 and hardware checks are separately reported in `docs/R4_STATUS.md`.
