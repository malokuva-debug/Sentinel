# R4 installation and privilege setup

## Standard install

1. Extract SENTINEL to a user-owned directory.
2. Run `./install.sh` as a normal user (never run the installer as root).
3. The installer installs only base build/runtime dependencies from the configured distribution APT sources. It does not bulk-install security tools or run `curl | sh` installers.
4. Launch with `./sentinel`. The API binds to loopback and refuses root execution.
5. Open **System Health** and verify database, runtime, desktop, resource, network and optional Ollama status.

Node.js 20+ is required for the frontend build. If the configured distribution repository does not provide a sufficiently new Node.js, install it through a trusted distribution/vendor package repository and rerun the installer. Ollama, testssl.sh and OWASP ZAP are optional upstream dependencies and are not installed by an unverified remote script.

## Optional restricted APT broker

The broker is not installed or enabled automatically. It is only needed for Tool Manager install/update and APT metadata refresh. For the supported layout, install the project at `/opt/sentinel-ai`, complete the normal user installation, then run:

```bash
sudo ./packaging/install-privileged-broker.sh
```

The helper creates the `sentinel` group and non-login service identity if absent, adds the invoking operator to the group, installs the root-owned broker unit and enables only that broker. Log out and back in after group membership changes. If SENTINEL is installed elsewhere, adjust the unit paths and helper's path guard before running it.

The helper copies the broker source into `/usr/local/lib/sentinel-ai-privileged/` as `root:root` read-only, so the interactive project owner cannot edit code that the root service executes. The broker socket is created as `root:sentinel` with mode `0660`. The API/frontend must remain unprivileged. The optional API systemd unit runs as `sentinel`; create `/etc/sentinel-ai` and `/etc/sentinel-ai/sentinel.env` with `SENTINEL_REVIEWER_KEY` and protect it with `root:sentinel` ownership and mode `0640` before enabling that service.

The broker rejects third-party or unrecognized APT source domains. Recognized domains are Kali, Debian and Ubuntu official domains. It accepts only package IDs compiled into `backend/app/privileged_broker.py`; it never accepts a command, executable path or arbitrary package string from the UI. APT maintainer scripts still execute as root as part of the trusted distribution package manager; therefore only trusted official repository configuration is accepted.

## Service deployment

`packaging/systemd/sentinel-api.service` is a hardened example for a non-root API service. Adjust the install paths and data directory before enabling it. Do not enable the API service as root.

## Backups and restore

Use System Health to download a SQLite online backup. Restore is available through `POST /api/system/database/restore`, requires the configured independent reviewer key, enforces a 100 MiB upload cap, checks SQLite integrity, schema version 4, required tables and the audit hash chain, then restores through SQLite's backup API. Keep an external copy of backups; the local database cannot protect itself from host-root compromise.

## R5 database upgrade note

R5 adds migration version 5 for project/asset relationship tables. Startup runs the additive migration and does not delete R3/R4 records. Back up your database before upgrading. R5 inventory API/UI is local-only and project creation requires a reviewed authorization document.
