# SENTINEL AI R17.9 DEV1 — Release Manifest

- Release: `17.9.0-dev1`
- Baseline: `SENTINEL_AI_R17_8_DEV1.zip`
- Baseline SHA-256: `726aa22f95cb08dbb4823a85652833e6573ce0481e959fe50c959120f3c19f55`
- Database schema: 22 (no new migration; R17.8 data preserved)
- Target candidates: Kali/Debian amd64 and arm64, dependency-gated; no platform certification implied.
- Application: `/opt/sentinel-ai/app`
- Virtualenv: `/opt/sentinel-ai/venv`
- Data: `/var/lib/sentinel-ai`
- Private config: `/etc/sentinel-ai/sentinel.env`
- Logs: `/var/log/sentinel-ai`
- Backups: `/var/backups/sentinel-ai`
- Default API bind: `127.0.0.1:8765`
- Default service identity: `sentinel:sentinel`
- Default remote access: disabled

## Included deployment components

- `install.sh`: interactive/minimal/standard/full, offline bundle support, preflight, secret/config generation, database migration and service deployment.
- `packaging/deploy_doctor.py`: read-only OS/resource/dependency detector.
- `packaging/validate_config.py`: secret, shell-safe value, remote-host and permission validator.
- `packaging/sentinel-admin.sh`: lifecycle operations.
- `packaging/sentinel-api-run`: non-systemd service runner.
- `packaging/systemd/sentinel-api.service`: hardened non-root API service.
- `packaging/systemd/sentinel-privileged.service` and `packaging/install-privileged-broker.sh`: optional restricted package broker.
- `packaging/nginx/sentinel.conf.example`: explicit TLS reverse-proxy deployment sample.
- `docs/R17_9_INSTALLATION_DEPLOYMENT.md`: operator instructions.

## Verification

- Backend regression: 411 passed.
- R17.9 deployment tests: 11 passed.
- Total: 422 passed, 0 failed.
- Python compileall and shell syntax: pass.
- TS/TSX syntax transpilation: 18 files, 0 syntax errors.
- OpenAPI: 282 paths, six spot checks passed.
- systemd unit verification: pass with temporary executable-path fixtures.
- Current preflight host: Debian 13 amd64, Python 3.13.5, Node 22.16.0.

## Release limitations

- Full Vite production build not verified because React, React DOM, Lucide and other npm packages were unavailable; `npm run build` fails at TypeScript module resolution.
- No `package-lock.json` or bundled `frontend/dist`; direct frontend versions are pinned but transitive versions are not locked.
- No full clean install, real upgrade, crash interruption, offline package installation, real service startup, Kali host or ARM64 host test.
- No production certification or independent security audit.

**Classification:** DEV1 source checkpoint with isolated lifecycle safety tests. Do not deploy as production-certified until the explicit gaps in `BUILD_STATUS.md` and `R17_9_TEST_REPORT.md` are closed.
