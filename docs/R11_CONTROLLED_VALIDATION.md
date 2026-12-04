# SENTINEL R11 — Controlled Validation and Adversary Emulation

**Release:** 11.0.0-dev1 · **Database schema:** 11 · **Classification:** development checkpoint

## Safety model

R11 separates discovery from validation. A scanner finding never launches a validation action. Each plan is bound to one existing project, one project-linked asset, the current approved and unexpired authorization document, one allowlisted test ID, named operator, and reviewed parameters. A separately authenticated reviewer approves the exact target and test. The authorization uploader cannot approve. At execution, SENTINEL rechecks the project authorization, asset link, current document status/expiry, approval status, exact target, reviewer/operator separation, and exact confirmation phrase.

The API never accepts shell text, arbitrary executable paths, arbitrary Metasploit module paths, or Atomic test commands. The current executable tests are deliberately narrow:

- `evidence_consistency`: local evidence string inspection with a 256 KB bound.
- `http_security_evidence_review`: offline parsing of operator-supplied response-header evidence; it sends no HTTP request.
- `lab_marker`: creates a uniquely named marker file under a SENTINEL-managed per-project sandbox directory; no OS command or external target is contacted.

## Tool integrations

### Metasploit

The catalog exposes a reviewed read-only HTTP title scanner descriptor and a blocked exploit category with module options, risk and execution status. **No Metasploit module is launched in R11.** A safe remote execution adapter remains outstanding because even a scanner module contacts the target and requires its own bounded transport, cancellation, option validation and integration tests.

### Atomic Red Team

The catalog includes a SENTINEL-local harmless lab marker test with prerequisites, expected behavior, detection opportunities and cleanup. External Atomic Red Team definitions are catalog-only and disabled: Atomic tests can execute arbitrary platform commands, so they cannot safely be exposed as an unrestricted command runner.

## Lab isolation

The R11 lab is a file-contained SENTINEL sandbox under the application data directory. It is **not** a VM, container, network namespace, or kernel isolation boundary. It must not be described as a disposable virtual machine. Marker cleanup verifies the SHA-256 of the exact artifact before deletion, verifies absence afterwards, and refuses to delete a modified artifact. Lab disposal is blocked while any artifact remains uncleaned.

## Evidence and audit

Each run stores plan, approval, project, asset, operator, tool, reviewed parameters, output, evidence SHA-256, start/end timestamps, status and cleanup state. The append-only audit chain records plan creation, approval, execution, revocation, cleanup and lab disposal. The evidence endpoint is scoped to project history; exported JSON includes only the recorded output and hashes.

## Attack-path simulation

The current graph view emits explicit R10 directory relationship edges as `theoretical_relationship` with `verified:false`. It does not infer reachability, execute actions, or label a path exploitable. A verified path requires a future separately approved validation and independent evidence.

## Security control validation

R11 records expected detection opportunities for the harmless local lab marker. It does not currently integrate EDR/SIEM sensors or prove that a defensive control detected an event. Detection outcomes must not be reported as validated until a sensor adapter, event correlation and controlled negative/positive test are implemented.

## API

- `GET /api/r11/catalog`
- `GET /api/r11/projects/{project_id}/coverage`
- `POST /api/r11/projects/{project_id}/labs`
- `GET /api/r11/projects/{project_id}/labs`
- `POST /api/r11/projects/{project_id}/labs/{lab_id}/dispose`
- `POST /api/r11/projects/{project_id}/plans`
- `GET /api/r11/projects/{project_id}/plans`
- `POST /api/r11/projects/{project_id}/plans/{plan_id}/approve`
- `POST /api/r11/projects/{project_id}/plans/{plan_id}/run`
- `POST /api/r11/projects/{project_id}/approvals/{approval_id}/revoke`
- `POST /api/r11/projects/{project_id}/runs/{run_id}/cleanup`
- `GET /api/r11/projects/{project_id}/runs`
- `GET /api/r11/projects/{project_id}/attack-path-simulation`

## Explicitly not implemented

- Remote Metasploit execution, including the catalogued auxiliary module.
- Arbitrary external Atomic Red Team tests.
- VM/container lifecycle and network isolation.
- General remote vulnerability proof-of-concept execution.
- EDR/SIEM live detection and telemetry correlation.
- Automatic cleanup for arbitrary third-party tools.
- Automated exploit chains or active attack-path execution.

These are not hidden behind mock buttons. Unsupported integrations report catalog-only or unavailable states.

## Verification

`python -m compileall -q backend tests`

`python -m unittest discover -s tests -q`

The test suite includes the existing intentionally vulnerable R7 training app as a source fixture and an R11 offline evidence fixture; no vulnerable service is exposed on a network. R11 tests cover allowlist enforcement, evidence bounds, exact asset binding, uploader/reviewer separation, expired/revoked authorization, approval revocation, exact confirmation, non-project asset rejection, lab artifact containment, hash mismatch refusal and verified cleanup.

Frontend TSX/TS syntax transpilation is checked separately. A full `tsc --noEmit` and Vite production build require project dependencies and are not implied by syntax transpilation.
