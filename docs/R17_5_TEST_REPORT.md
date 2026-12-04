# R17.5 DEV1 — Test and Verification Report

## Environment

- Linux x86_64 development container, Python 3.13, SQLite.
- R17.4 DEV1 archive extracted as baseline; schema remains version 20.
- No external Docker/Podman daemon, Kubernetes cluster, cloud tenant, AD forest or Entra tenant was available for live integration testing.

## Backend regression results

All 30 backend test modules were executed in bounded batches to avoid the command execution window. Batch results:

| Batch | Modules | Passed |
|---|---|---:|
| 1 | assessment orchestration, R16 automation/API, R12 code security, R10 identity, R17.5 infrastructure | 84 |
| 2 | R8 infrastructure, job engine, R14 local AI, operational tool registry, platform, privileged broker | 62 |
| 3 | probe, process runner, R13 forensics, R17 security boundary, R4 API, migrations | 80 |
| 4 | R8 API, R5 recon, R15 reporting, scanner evidence, scope, tool registry | 55 |
| 5 | R17.2 unified execution, R11 validation, R6 vulnerability, R7 web, wireless, R9 wireless | 97 |
| **Total** | **30 modules** | **378 passed** |

After the R17.5 adapter registration was added to the R17.4 assessment allowlists and the R10 live connector adapter was registered, the affected batches were rerun. The final test count is **378 passed**, counted once across the five bounded batches. No failing test remains known.

A single monolithic `pytest -q` invocation exceeded the 120-second command window at approximately 38% progress. This was an execution timeout, not a test failure; the suite was rerun in bounded batches.

## R17.5-specific checks

- 21 R17.5 helper tests pass, including safe-port bounds, DNS validation/network failure, missing tools, CLI timeout/output bounds, credential/permission error handling, secret redaction, throttling retry, container inventory truncation, cloud scope validation, Kubernetes context validation, Graph continuation URL allowlisting, AD Kerberos indicators, identity deduplication and adapter registration.
- Existing R5, R8, R9, R10, R17.2 and R17.4 focused suites pass.
- Python `py_compile` passes for `main.py`, `identity_r10.py`, `infrastructure_r175.py` and `unified_execution.py`.
- R17.5 adapters are registered in the existing approval-gated R17.2 engine.

## Not performed

No live controlled infrastructure/identity environment was available. Therefore no live success is claimed for Docker, Podman, Kubernetes, AWS, Azure, GCP, Active Directory or Entra ID. Tests use controlled fixtures/mocks for process results and error cases. A separate disposable lab/tenant verification is still mandatory before production certification.
