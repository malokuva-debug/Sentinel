# SENTINEL R17.9 DEV1 — Installation and Deployment

## Scope and release class

R17.9 continues the R17.8 source tree and schema 22. It does not reset the database or replace the R16/R17 execution, assessment, evidence, worker or plugin subsystems. The installer keeps persistent state outside the application tree:

- Application: `/opt/sentinel-ai/app`
- Python virtual environment: `/opt/sentinel-ai/venv`
- Projects, SQLite database, evidence, reports, authorization documents, plugin data and other runtime state: `/var/lib/sentinel-ai`
- Private production environment: `/etc/sentinel-ai/sentinel.env`
- Installation/runtime logs: `/var/log/sentinel-ai`
- Operator backups: `/var/backups/sentinel-ai`

This is a DEV1 deployment checkpoint, not a production certification. The current execution environment was Debian GNU/Linux 13 (trixie), amd64, Python 3.13.5 and Node 22.16.0. The full installer was not run end-to-end because frontend packages could not be retrieved and the archive contains no prebuilt production frontend. Kali and ARM64 were not tested.

## Supported installation candidates

The installer accepts Kali/Debian-family distributions on amd64 and arm64, provided the host has Python 3.11+, a working APT/dpkg toolchain, sufficient free space, and the required wheels. A frontend build requires Node.js 18+ and npm; a prebuilt `frontend/dist` or offline `frontend-dist.tar.gz` removes the Node build-time requirement.

Acceptance by the preflight is a dependency check, not a claim that a target was field-tested. See `packaging/deploy_doctor.py` for the read-only detection report. Debian 11/Python 3.9 is not supported by this release's installer.

## Install

Run from the extracted release directory:

```bash
sudo ./install.sh
```

The interactive profile choices are:

- `minimal`: core application and production UI; no optional discovery packages
- `standard`: minimal plus common discovery utilities (`nmap`, `dnsutils`, `whois`, `git`, `jq`)
- `full`: standard plus additional diagnostics (`traceroute`, `netcat-openbsd`, `tcpdump`)

Non-interactive example:

```bash
sudo ./install.sh --profile standard --non-interactive
```

The installer detects distribution/release, kernel, architecture, CPU count, RAM, free disk, Python/Node and package manager. It emits timestamped log entries and `[PROGRESS]` percentages. A failure records the step, command line and recovery guidance. Existing app files are retained as rollback copies; an upgrade snapshots data/configuration before changing the application. If a process is interrupted between the application directory swaps, the next installer invocation attempts to recover the latest `app.rollback-*` copy.

Frontend npm install/build lifecycle scripts run in a disposable build directory as the unprivileged `nobody` account, never as root. The installer does not run the API as root. It creates a system `sentinel` user with a non-login shell, installs a dedicated virtual environment, initializes/upgrades SQLite as that user, validates database integrity, generates missing secrets and validates production configuration before starting the service.

## Optional restricted privileged broker

The root package broker is deliberately not enabled by default. It runs only when explicitly requested:

```bash
sudo ./install.sh --profile standard --enable-privileged-broker
```

The broker accepts only the fixed package allowlist in `backend/app/privileged_broker.py`, checks configured APT repository hosts, uses a root-owned executable, and exposes a mode-0660 Unix socket owned by `root:sentinel`. The installer does not add the interactive operator to the `sentinel` group. Do not widen socket/group permissions.

## Offline installation bundle

Prepare a bundle for the exact target distribution release and architecture:

```text
offline/
  debs/                  # required .deb files and dependency closure for this target
  wheels/                # all pinned Python wheels for this Python/architecture
  frontend-dist.tar.gz   # optional prebuilt Vite output; index.html at archive root
  npm-cache/             # optional npm cache if building from source offline
```

Then:

```bash
sudo ./install.sh --profile minimal --offline ./offline --non-interactive
```

If `frontend-dist.tar.gz` is supplied, Node/npm are not needed. Without a prebuilt UI, the offline npm cache must contain every package and resolution metadata required by the current `package.json`. Python wheelhouses and APT package sets are architecture/release-specific; do not reuse amd64 wheels for arm64. Missing transitive packages cause a fail-closed error rather than a partial install.

R17.9 pins direct frontend dependency versions but the checkpoint does not yet include a generated `package-lock.json`. Therefore, an online npm install is not yet fully transitive-lockfile reproducible. For offline or reproducible deployment, use a reviewed prebuilt frontend bundle until a lockfile is added and the build is verified.

## Service and launch

On active systemd hosts, the installer enables `sentinel-api.service`. The service:

- runs as `sentinel:sentinel`, never root
- binds only to `127.0.0.1:8765`
- serves the built frontend and API from the same origin
- runs one Uvicorn worker to preserve the existing in-process job/worker coordination model
- applies systemd filesystem, kernel, capability, process, CPU, memory and file-descriptor restrictions
- restarts on failure and logs to the system journal

On hosts without active systemd, the installer uses `start-stop-daemon` and `/usr/local/bin/sentinel-api-run`; logs go to `/var/log/sentinel-ai/api.log`. If neither service manager is available, installation stops with an explicit error.

Commands:

```bash
sudo sentinel status
sudo sentinel start
sudo sentinel stop
sudo sentinel restart
sudo sentinel logs
sudo sentinel doctor
```

Local UI: `http://127.0.0.1:8765/`

API health: `http://127.0.0.1:8765/api/health`

The old Vite preview launcher is retired for production. Vite's development server remains loopback-bound and proxies `/api` plus WebSocket traffic to the backend during development.

## Remote access (explicit opt-in)

Remote access is not enabled by default. Keep the API bound to loopback and put a TLS reverse proxy on the same host. Copy `packaging/nginx/sentinel.conf.example`, install a valid certificate, and edit `/etc/sentinel-ai/sentinel.env`:

```ini
SENTINEL_REMOTE_MODE=1
SENTINEL_REMOTE_ALLOWED_HOSTS=sentinel.example.com
```

Use an exact hostname allowlist, then restart SENTINEL. The backend still requires the proxy-to-API connection to originate locally; do not expose port 8765 directly to the network. The frontend uses same-origin API URLs and `wss` automatically under HTTPS. Configure firewall rules for the TLS proxy only.

## Lifecycle

```bash
sudo sentinel repair
sudo sentinel backup
sudo sentinel restore /var/backups/sentinel-ai/sentinel-manual-YYYYMMDDTHHMMSSZ.tar.gz --confirm-restore
sudo sentinel upgrade
sudo sentinel uninstall
```

- `repair` verifies the existing app/config, re-applies schema migrations, checks SQLite integrity and repairs service wiring. It refuses to invent replacement credentials if the private config is missing.
- `backup` stops the API before archiving both `/var/lib/sentinel-ai` and `/etc/sentinel-ai`; the resulting archive is mode 0600 and a SHA-256 digest is printed.
- `restore` requires `--confirm-restore`, creates a pre-restore safety backup, validates every archive path, rejects symlink/device entries, restores data/configuration and checks SQLite integrity where a database is present.
- `upgrade` invokes the installed release installer. Prefer running `sudo ./install.sh` from the new extracted release for a version change.
- `uninstall` removes the application/service but preserves data, config, backups and logs. It never silently deletes projects, evidence, reports, audit records or authorization documents.

Destructive data removal requires both flags and a typed confirmation:

```bash
sudo sentinel uninstall --purge-data --confirm-delete-data
```

A protected pre-purge archive is created before `/var/lib/sentinel-ai` and `/etc/sentinel-ai` are removed. Backups and logs remain.

## Logs and recovery

- Install log: `/var/log/sentinel-ai/install-*.log`
- Install report: `/var/log/sentinel-ai/installation-report.txt`
- systemd API logs: `journalctl -u sentinel-api -f`
- broker logs when enabled: `journalctl -u sentinel-privileged -f`
- non-systemd API log: `/var/log/sentinel-ai/api.log`

On a failed upgrade, the installer attempts to restore the prior application tree and restart the prior service. Persistent data is kept outside the application tree. If the installer was forcibly killed during the app directory swap, rerun the installer; it checks for the latest `app.rollback-*` recovery copy.

## Verification performed for this checkpoint

- R17.8 regression suite: inherited baseline of 411 backend tests; R17.9 suite is rerun and recorded in `R17_9_TEST_REPORT.md`.
- Deployment-focused tests cover production UI/static routing, same-origin API/WebSocket source, explicit remote-host gate, database repair/migration with existing project files, backup/restore, non-destructive uninstall, explicitly confirmed purge, malicious symlink archive rejection, missing dependency reporting, shell syntax and service hardening assertions.
- `systemd-analyze verify` validates both unit files in a temporary executable-path fixture.
- `packaging/deploy_doctor.py` detects the current environment as Debian 13 amd64 with Python 3.13.5 and Node 22.16.0; it is a preflight report only.

Not performed: clean end-to-end install, real R17.8-to-R17.9 service upgrade, SIGKILL/power-loss recovery, offline package install, live systemd service start, non-systemd service start, Kali install, Debian amd64 install, ARM64 install, real Nginx/TLS remote deployment, or full frontend production build. Do not advertise these as tested.
