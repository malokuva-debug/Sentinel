# SENTINEL AI Architecture — R17 Source Release

## Runtime

- **Frontend:** React 18 + TypeScript + Vite + Tailwind + Lucide. Local preview is served on `127.0.0.1:5173`.
- **API:** FastAPI / Pydantic on `127.0.0.1:8765`; startup refuses root execution outside test mode.
- **Persistence:** SQLite with additive schema migrations, foreign keys, WAL and tamper-evident audit hash chain.
- **Background work:** asyncio job engine and workflow scheduler; bounded process adapters use argument arrays rather than shell command construction.
- **Local AI:** optional Ollama loopback integration; AI output is advisory and plans require human review.
- **Privilege boundary:** optional Unix-socket broker with fixed package allowlist and trusted repository validation; API process remains unprivileged.

## Functional modules

| Release | Domain | Core modules |
|---|---|---|
| R3 | Original platform baseline | Legacy project, target, scan, findings and evidence paths; original R3 standalone archive was unavailable during this R17 audit. |
| R4 | Runtime foundation | `platform.py`, `process_runner.py`, `job_engine.py`, `privileged_broker.py`, database migrations and capability API |
| R5 | Recon / assets | `recon_r5.py`, shared asset inventory, graph and snapshots |
| R6 | Vulnerability intelligence | `vulnerability_engine.py`, `vulnerability_adapters.py` |
| R7 | Web/API security | `web_security.py`, controlled HTTP client, passive tests and API import |
| R8 | Network/infrastructure | `infrastructure_r8.py`, host/service inventory and network review |
| R9 | Wireless/hardware | `wireless.py`, `wireless_r9.py`, device permissions and offline capture analysis |
| R10 | Identity | `identity_r10.py`, identity graph and review records |
| R11 | Controlled validation | scoped plans, approvals, lab artifacts and evidence |
| R12 | Code/supply chain | `code_security_r12.py`, SAST/secret/dependency/SBOM and binary metadata |
| R13 | Purple team/forensics | `purple_forensics_r13.py`, normalized events, detection rules and evidence custody |
| R14 | Local AI analyst | `analyst_r14.py`, Ollama, prompt-injection handling and evidence context |
| R15 | Reporting/collaboration | reporting helpers, users/sessions, project roles, findings, reports and client portal |
| R16 | Automation/extensibility | `automation_r16.py`, declarative plugin SDK, schedules, signed inbound webhooks and local workers |

## Security-critical data flow

1. Operator registers project assets and attaches authorization evidence.
2. Human reviewer independently approves or rejects the authorization document.
3. Scoped operations validate the exact asset and current authorization before dispatch.
4. Adapters execute only their defined operation and return bounded output/evidence.
5. Findings and evidence are persisted with hashes and audit events.
6. AI may summarize evidence or propose plans; it cannot approve or execute an operation.
7. R15 users/roles govern the later collaboration and reporting modules; R16 workflow execution revalidates authorization.

## Deployment boundary

The R17 candidate is local-only and single-host. The loopback middleware is an exposure boundary, not a complete identity boundary. Older R3–R14 routes and WebSockets are not uniformly authenticated with R15 sessions. Do not expose remotely or treat this build as a multi-user production deployment.
