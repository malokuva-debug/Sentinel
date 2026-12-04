# SENTINEL Installation Guide — R17.10 Audit Checkpoint

This guide describes the R17.9 installer retained in the R17.10 audit source. The installer is **not certified by this audit**. Use a disposable Debian 13 amd64 VM for evaluation; do not deploy on production data.

## Preconditions

- Debian-family amd64 host; root access for package/service setup.
- Python/venv, APT/dpkg and service manager or supported fallback.
- Frontend dependencies and a verified production `frontend/dist` bundle are required for a complete UI deployment. The R17.9 archive does not include a verified build; the R17.10 audit attempted the build and it failed due to missing npm dependencies.
- Keep authorization records and project data in persistent data storage; never place secrets in source control.

## Preflight and profiles

Run the read-only doctor first:

```bash
python3 packaging/deploy_doctor.py --json
```

The installer supports interactive minimal, standard and full profiles and accepts offline package inputs. Profile dependency closure and offline install have not been validated end-to-end in this audit.

## Install

From a disposable evaluation host, inspect `install.sh` and the full `docs/R17_9_INSTALLATION_DEPLOYMENT.md` before running it. The installer requires root for OS-level actions. Do not bypass failed dependency/configuration checks. The application service is designed to run as the dedicated `sentinel` user and bind to `127.0.0.1:8765`.

## Post-install verification

Use the admin lifecycle helper:

```bash
sudo sentinel-admin status
sudo sentinel-admin doctor
sudo sentinel-admin logs
```

Check the service user, private config permissions, generated secrets, database integrity and frontend/API health before use. Remote access is not enabled by default; configure only the documented same-host TLS reverse proxy and exact host allowlist if remote browser access is required.

## Upgrade

1. Take and verify a backup before upgrade.
2. Preserve the existing `/var/lib/sentinel-ai` data and `/etc/sentinel-ai` configuration.
3. Use the documented `sentinel-admin backup` and `sentinel-admin upgrade` workflow.
4. Verify schema integrity, service health and a test project/evidence/report after upgrade.
5. Retain the rollback copy until acceptance.

R17.8-to-R17.9 live upgrade has not been tested in this audit. Treat all upgrades as maintenance-window operations on a disposable copy first.

## Backup and restore

Create an encrypted/off-host copy of backups according to the operator's retention policy. Validate the archive and restore it to a separate disposable instance before relying on it. Restore requires explicit confirmation; archive path traversal and symlink/device entries are rejected by code and isolated tests.

## Uninstall

Default uninstall preserves persistent projects, evidence, reports, audit records and authorization documents. Destructive purge is deliberately separate and requires explicit flags, typed confirmation and pre-purge backup. Never request purge unless data destruction is explicitly intended and independently approved.

## Troubleshooting

- **Dependency failure:** stop; use `deploy_doctor.py`, install only the documented missing OS packages, then rerun preflight.
- **Frontend build failure:** install dependencies from a reviewed lockfile in a network-enabled build environment, run `npm ci` and `npm run build`, package the resulting `frontend/dist`, then rerun doctor. No lockfile is currently present in this checkpoint.
- **Configuration validation failure:** inspect the exact line in the installer log; correct `/etc/sentinel-ai/sentinel.env` with restrictive permissions. Do not substitute default or hard-coded production credentials.
- **Service won't start:** inspect `sentinel-admin logs`, `systemctl status sentinel-api` where systemd is active, config validation and database integrity. Do not delete the database as a repair step.
- **Plugin cannot execute:** confirm bubblewrap is installed and supported; SENTINEL must fail closed if sandbox isolation is unavailable. Do not enable host-process fallback.
- **Remote browser denied:** confirm explicit remote mode, exact allowed hostname, same-host TLS proxy and forwarded-host configuration. Do not expose the API directly to the public network.
- **Restore fails:** preserve the original backup and live data; test archive integrity and restore into a separate empty instance before retrying.

See `docs/R17_9_INSTALLATION_DEPLOYMENT.md` for the original detailed installer contract and `R17_9_TEST_REPORT.md` for its prior isolated-test limitations.


## Reproducible frontend build gate
A source build requires `frontend/package-lock.json`; the installer runs `npm ci` as the unprivileged `nobody` account and refuses an unlocked `npm install`. Generate and review the lockfile in a network-enabled controlled build environment. Alternatively, provide a separately reviewed production UI bundle (`frontend-dist.tar.gz` in the offline bundle). A prebuilt bundle bypasses the npm build step but does not replace browser acceptance testing.
