# SENTINEL R17.9 DEV1 — Test Report

## Summary

**Release class: DEV1 — not installation-certified.**

- Existing backend regression suite: **411 passed, 0 failed** across five bounded batches (83 + 65 + 106 + 81 + 76).
- R17.9 deployment-focused suite: **11 passed, 0 failed**.
- Combined executed unit/regression tests: **422 passed, 0 failed**.
- Python compilation: PASS.
- Shell syntax checks: PASS.
- TypeScript/TSX syntax transpilation: **18 files, 0 syntax diagnostics**.
- OpenAPI route checks: **6/6 passed**, 282 paths enumerated.
- systemd unit parser/verification: PASS for API and optional broker units using temporary executable-path fixtures.
- Full frontend production build: BLOCKED by absent dependencies; not passed.
- Full OS installation / upgrade / offline / target certification: NOT RUN.

## R17.9 deployment tests

`python3 -m unittest tests.test_r179_deployment -v`

1. Production UI root/assets served from same-origin backend; unknown API path does not fall through to SPA HTML.
2. Backup/restore restores project, evidence, report, audit, authorization-document and private config fixture content; restore requires explicit flag; default uninstall preserves all persistent paths.
3. Frontend source uses same-origin API and `ws`/`wss` derived from current page scheme; no production hard-coded loopback API URL remains.
4. Installer/admin shell syntax and service hardening directives verified.
5. Read-only deployment doctor reports missing Node/npm when frontend build is required and does not mutate host.
6. Purge is refused without both destructive flags; confirmed purge creates a pre-purge archive before deleting test data/config.
7. Remote browser host is rejected by default and accepted only with explicit remote mode and exact allowlisted hostname (through the local proxy peer test harness).
8. Repair reinitializes/validates schema 22 and preserves existing project files in an isolated data directory.
9. Restore rejects symlink/device archive entries before replacing live data.
10. Upgrade dispatch preserves the stored minimal/standard/full profile when invoking the installer.
11. Production config validation checks generated secrets, exact remote host allowlists, shell-safe values and restrictive file permissions.

These are isolated tests using temporary directories and ASGI fixtures. They are not a full OS installation or service deployment.

## Existing backend regression batches

| Batch | Test modules | Result |
|---|---|---:|
| 1 | assessment orchestration, automation, code security, identity, infrastructure | 83 passed |
| 2 | job engine, local AI, tool registry, platform, privileged broker, probe/process runner | 65 passed |
| 3 | purple/forensics, wireless reverse, analyst, worker agent, security boundary, R4 API/migrations | 106 passed |
| 4 | R8 API, recon, reporting, scanner evidence, scope, tool registry, unified execution | 81 passed |
| 5 | validation, vulnerability, web, wireless | 76 passed |
| **Total** | **33 existing test modules** | **411 passed** |

## Additional checks

- `python3 -m compileall -q backend tests packaging tools`: PASS.
- `bash -n install.sh sentinel packaging/sentinel-admin.sh packaging/install-privileged-broker.sh packaging/sentinel-api-run`: PASS.
- TypeScript syntax-only transpilation via installed TypeScript compiler: 18 `.ts`/`.tsx` files, 0 syntax errors.
- OpenAPI: 282 unique paths; six spot checks for health, R17.8 worker, plugin, CI, and R16 workflow endpoints passed.
- `systemd-analyze verify packaging/systemd/sentinel-api.service packaging/systemd/sentinel-privileged.service`: PASS when expected executable paths and environment file were provisioned as temporary fixtures. The current container has no active systemd manager.
- `python3 packaging/deploy_doctor.py --require-frontend-build --json`: ready, Debian GNU/Linux 13 (trixie), kernel 6.18.57, amd64, AMD EPYC 9V74, 3 visible logical CPUs, 5948 MiB RAM, Python 3.13.5, Node v22.16.0, APT/dpkg, start-stop-daemon, no missing preflight dependencies.

## Frontend build blocker (exact)

Command:

```text
cd frontend && npm run build
```

It invokes `tsc -b && vite build` and exits non-zero because the source archive has no `frontend/node_modules` and the dependencies are unavailable. Representative first errors:

```text
src/AIAnalystWorkspaceR14.tsx(1,40): error TS2307: Cannot find module 'react' or its corresponding type declarations.
src/AIAnalystWorkspaceR14.tsx(2,101): error TS2307: Cannot find module 'lucide-react' or its corresponding type declarations.
src/main.tsx(1,19): error TS2307: Cannot find module 'react' or its corresponding type declarations.
src/main.tsx(1,49): error TS2307: Cannot find module 'react-dom/client' or its corresponding type declarations.
```

An online `npm install --package-lock-only --ignore-scripts --no-audit --no-fund` attempt timed out at the 120-second command limit. Offline retry returned:

```text
npm error code ENOTCACHED
npm error request to https://registry.npmjs.org/@vitejs%2fplugin-react failed: cache mode is 'only-if-cached' but no cached response is available.
```

The 18-file syntax transpilation does not replace TypeScript semantic checking or Vite production build. Direct frontend dependencies are exact-version pins, but no `package-lock.json` exists yet.

## Not tested / not claimed

- No clean end-to-end installer run on Debian/Kali.
- No real existing R17.8 service upgrade, systemd service startup, or start-stop-daemon background service test.
- No SIGKILL/power-loss interruption injection; recovery logic is source-reviewed but not crash-tested.
- No offline APT/wheel/npm install against a real disconnected host.
- No live systemd broker, APT broker request, Nginx TLS, external remote browser or production secrets exercise.
- Kali Rolling amd64, Debian amd64 as a separate host, Kali/Debian ARM64 and any other OS/architecture remain untested.
- No real frontend build or browser E2E.

**Conclusion:** the R17.9 installation/lifecycle implementation and isolated safety tests are present, but this checkpoint cannot claim a reproducible clean installation on Kali, Debian or ARM64 until the frontend build and per-target installer tests are completed.
