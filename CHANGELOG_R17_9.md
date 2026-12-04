# R17.9 DEV1 — Installation and Deployment

- Replaced the source-tree/Vite-preview installation flow with a system deployment under `/opt/sentinel-ai`, `/var/lib/sentinel-ai`, `/etc/sentinel-ai` and `/var/log/sentinel-ai`.
- Added Kali/Debian amd64/arm64 dependency-gated system detection and read-only `deploy_doctor.py` reporting distribution, release, kernel, architecture, CPU, RAM, disk and dependency status.
- Added interactive minimal/standard/full profiles, target-specific offline APT/Python/npm/prebuilt-frontend inputs, Python virtualenv, schema migration and database integrity validation.
- Added dedicated non-root `sentinel` account, private environment file, generated reviewer/webhook/CI/worker secrets, restrictive ownership and file modes.
- Added hardened loopback systemd API service and a start-stop-daemon fallback for non-systemd hosts. Optional root broker is opt-in and its socket is restricted to the sentinel group.
- Added same-origin production frontend serving, relative frontend API/WebSocket URLs, Vite development proxy and explicit same-host TLS reverse-proxy remote mode.
- Added lifecycle commands for start/stop/restart/status/logs/doctor/repair/backup/restore/upgrade/uninstall.
- Added safe backup restore validation and non-destructive uninstall; data purge requires explicit flags, typed confirmation and a pre-purge backup.
- R17.8 schema 22 and all prior assessment/execution functionality remain intact.
