# SENTINEL R17.10 Audit Test Report

## Summary

- Backend regression: 411 passed, 0 failed, five bounded batches.
- R17.9 deployment tests: 11 passed, 0 failed.
- Total: 422 passed, 0 failed.
- Python compileall: PASS.
- Installer/admin/launcher shell syntax: PASS.
- systemd unit parser: PASS with temporary executable-path fixtures.
- Static high-confidence secret scan: 253 text/source files, 0 pattern matches.
- Full frontend production build: FAIL/BLOCKED.
- npm dependency installation: timed out at 180 seconds.
- Clean host installation, real upgrade, interruption, offline install: NOT RUN.
- Kali/ARM64: NOT TESTED.
- bwrap plugin runtime: NOT TESTED (binary absent).
- Live remote mTLS worker, external webhook/CI and production reverse proxy: NOT TESTED.
- Independent security audit: NOT PERFORMED.

## Backend test batches

| Batch | Modules | Tests | Result |
|---|---|---:|---|
| 1 | assessment orchestration, automation, automation API, code security, identity, infrastructure R17.5/R8 | 83 | PASS |
| 2 | job engine, local AI, operational tool registry, platform, privileged broker, probe, process runner | 65 | PASS |
| 3 | purple/forensics, R17.6 wireless/reverse, R17.7 analyst, R17.8 worker agent, R17 security boundary, R4 API/migrations | 106 | PASS |
| 4 | R8 API, recon, reporting, scanner evidence, scope, tool registry, unified execution | 81 | PASS |
| 5 | validation, vulnerability, web, wireless, wireless R9 | 76 | PASS |
| **Total** | **33 backend modules** | **411** | **PASS** |
| Deployment | R17.9 deployment lifecycle | 11 | PASS |

## Frontend failure (exact)

Command: `cd frontend && npm run build`

Script: `tsc -b && vite build`

First errors include:

```text
src/AIAnalystWorkspaceR14.tsx(1,40): error TS2307: Cannot find module 'react' or its corresponding type declarations.
src/AIAnalystWorkspaceR14.tsx(2,101): error TS2307: Cannot find module 'lucide-react' or its corresponding type declarations.
src/main.tsx(1,19): error TS2307: Cannot find module 'react' or its corresponding type declarations.
src/main.tsx(1,49): error TS2307: Cannot find module 'react-dom/client' or its corresponding type declarations.
```

No package-lock, node_modules or dist directory is present. npm install was attempted but timed out at 180 seconds. Syntax-only TS transpilation from the R17.9 record is not a substitute for semantic type validation or Vite build.

## Full discovery behaviour

A monolithic `python -m unittest discover -s tests -v` run exceeded the 300-second tool limit during a remote proxy test. The 33 backend test modules were then run in the five documented batches and all completed successfully. The deployment suite completed separately in 8.39 seconds.

## Environment

Debian GNU/Linux 13.3 (trixie), amd64, kernel 6.18.57; Python 3.13.5, pip 25.1.1, Node 22.16.0, npm 10.9.2, global TypeScript 5.8.3, Chromium 144.0.7559.96, systemd 257.9, GCC 14.2.0. `bwrap` absent; no active systemd manager.

## Performance sample

Synthetic temporary SQLite DB: schema init 0.0536 s; 10,000 rows × 1 KiB insert 0.1168 s; count 0.002311 s; non-indexed equality lookup 0.00325 s; DB file 14,843,904 bytes; Python process RSS ~102.49 MiB. Single run only; not a product load test.

## Release decision

NO-GO. Backend tests passing does not override the failed frontend build and untested installation/runtime compatibility gates. Do not issue production certification.


## AUDIT2 continuation verification
- Deployment regression module after hardening: 12 passed, 0 failed (includes the new lockfile-preflight test).
- Installer shell syntax: PASS. Python compilation for changed preflight and test module: PASS.
- npm lockfile generation did not complete within 120 seconds. Direct registry lookup failed with `EAI_AGAIN` for `registry.npmjs.org`.
- No npm dependency installation, TypeScript semantic build, Vite production build or browser E2E is claimed.
- Release remains NO-GO / NOT CERTIFIED.
