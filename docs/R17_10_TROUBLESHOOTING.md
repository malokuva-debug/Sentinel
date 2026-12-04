# SENTINEL Troubleshooting — R17.10 Audit Checkpoint

## Current known blockers

- Frontend build cannot pass without React, React DOM, Lucide and the rest of the pinned npm dependency tree. The source has no lockfile. npm registry install timed out in the audit environment.
- Plugin execution requires bubblewrap; it is absent in the audit environment. The expected behaviour is fail-closed, not execution without isolation.
- Kali and ARM64 are untested. Do not force installation by overriding architecture checks.
- Systemd unit parser checks passed, but this container has no active systemd manager. Actual service startup is unverified.

## Diagnostics

```bash
python3 packaging/deploy_doctor.py --json
sudo sentinel-admin doctor
sudo sentinel-admin status
sudo sentinel-admin logs
```

Record the full timestamped install log and exact failed step. Preserve database/config before repair. Never delete `projects`, evidence, reports, audit, authorization documents or the persistent database as a generic troubleshooting step.

## Recovery principles

- Repair should be non-destructive; take a backup first.
- Restore into a separate path/instance before replacing live data.
- Do not disable authorization checks, scope checks, TLS verification, sandbox isolation or service hardening to work around errors.
- Keep secrets private and do not paste them into diagnostic reports.


## Frontend build stops because package-lock.json is missing
This is an intentional fail-closed check. Do not work around it with `npm install` on the target server. In a controlled network-enabled build environment, generate and review `frontend/package-lock.json`, then validate it with `npm ci` and `npm run build`. For offline deployment, use a reviewed production UI archive instead of resolving dependencies on the target host.

## npm registry DNS error (`EAI_AGAIN`)
The build host cannot resolve or reach `registry.npmjs.org`. Check DNS, outbound HTTPS policy and the configured npm registry. Do not create a partial lockfile or claim a successful build. Retry only after connectivity is restored, or use a vetted internal npm mirror.
