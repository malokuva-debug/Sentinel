# R17.17 DEV1 — Autonomous Infrastructure Assessment

## Purpose
R17.17 adds a single accepted-engagement workflow that plans and coordinates the existing SENTINEL infrastructure assessment adapters across registered in-scope assets. It does not replace R17.2 job execution, authorization review, asset registration, R17.16 web validation or earlier infrastructure modules.

## Workflow
1. An operator opens **Autonomous Infrastructure** and selects an assessment project.
2. `GET /api/r17.17/projects/{project_id}/preview` returns the exact currently authorized asset inventory, per-asset module plan, authorization-document hash, scope/exclusions, and an acceptance phrase bound to a SHA-256 digest.
3. The operator types the exact phrase and submits `POST /api/r17.17/projects/{project_id}/run`.
4. SENTINEL writes immutable R17.17 acceptance and a corresponding R17.16 web-profile acceptance record, then submits one R17.2 job per authorized in-scope asset (maximum 20 per run).
5. Each job waits for independent reviewer approval. After approval, the coordinator revalidates the current authorization, expiry, scope, exclusions, full authorized asset inventory, asset attributes and operator acceptance before every nested adapter.
6. The coordinator selects only fixed existing adapters for the asset type. Results are retained in the job's structured result and the existing module evidence stores.
7. `GET /api/r17.17/projects/{project_id}/report` returns a hash-stamped assessment report. It remains in progress until all jobs are terminal and requires human review before disclosure.

## Current module selection
- `web`, `website`, `api`: fixed TCP service observations, conditional TLS verification, R17.16 read-only HTTP/API discovery and existing web assessment record inventory.
- `domain`, `subdomain`: DNS resolution, fixed TCP observations, conditional TLS verification and web discovery only if an expected web port is open.
- `host`: DNS/TCP/TLS observations; web discovery only when an expected web port is open; Linux/Windows read-only host posture and Docker/Podman inventory only when the registered hostname exactly matches this local machine; user, administrator and share details are redacted in the orchestration result.
- `ipv4`, `ipv6`, `network_device`, `iot_device`: fixed TCP observations, bounded empty-datagram UDP metadata probes and conditional TLS verification.
- `cloud_resource`: read-only AWS/Azure/GCP inventory only when exact provider/account/project metadata is registered; Kubernetes inventory only when an exact matching context is registered.
- `wifi`, `bluetooth`: existing approved wireless inventory snapshot only. No pairing, connection, capture, deauthentication or radio transmission is initiated.
- Unknown asset types receive existing project evidence snapshots and an explicit unsupported-profile status; no guessed tool operation is attempted.

## Fixed limits
- Maximum 20 assets per run (matches the R17.2 active-job quota).
- TCP connect-only checks on a fixed list of 15 service ports; no application protocol payloads.
- Up to three empty UDP datagrams on a fixed allowlist for selected network asset types.
- Up to eight R17.16 HTTP/OPTIONS requests per web asset; redirects are not followed.
- No arbitrary command strings, shell execution, caller-selected port lists, exploit payloads, credential attempts, infrastructure changes, persistence, stealth, destructive tests or data extraction.
- Every job remains independently reviewer-approved, cancellable and auditable through R17.2.

## API
- `GET /api/r17.17/catalog`
- `GET /api/r17.17/projects/{project_id}/preview`
- `POST /api/r17.17/projects/{project_id}/run`
- `GET /api/r17.17/projects/{project_id}/report`

## Honest capability boundary
R17.17 is autonomous orchestration across the currently implemented bounded assessment adapters. It is not yet an all-protocol exploit engine or universal compromise agent. It does not autonomously exploit web, network, wireless, Bluetooth, database, directory or cloud vulnerabilities. Wireless is inventory-only; deep code, identity, database and directory assessments still need their dedicated source evidence or connection references. A completed adapter means that the observation ran, not that the target is vulnerable. Confirmed exploit count remains zero unless a separate approved validation workflow proves otherwise.

## Verification
See `BUILD_STATUS.md` for exact test batches and remaining release gates. R17.17 tests use mocked nested adapters and temporary SQLite databases; no external target was contacted during this build.
