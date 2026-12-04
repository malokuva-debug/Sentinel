# SENTINEL AI R15 — Reporting, Collaboration and Client Delivery

**Release:** `15.0.0-dev1` · **Schema:** 16 · **Status:** development checkpoint, not production-certified.

## What R15 adds

- Professional executive, technical and combined assessment report snapshots.
- PDF, HTML, DOCX, CSV and JSON exports.
- Unified report findings from the R15 finding register and existing R6 vulnerability, R7 web/API and R10 identity finding stores. Original source records are not mutated.
- Finding details: affected asset, severity, confidence, source, evidence references and SHA-256, reproduction, remediation, references, business impact and lifecycle/retest status.
- Evidence upload for screenshots, logs, tool output and artifacts (12 MiB per file), project/finding association, SHA-256 integrity verification on download, restrictive file permissions where supported.
- Finding assignment, comments, append-only lifecycle history, remediation/retest states and a dedicated reviewer retest operation. `verified_fixed` cannot be set through the ordinary status update route; it requires a project-linked evidence file whose hash is rechecked.
- Risk acceptance with a different named human approver, minimum justification length, expiry, reviewer decision, expiry processing and audit events. The requester cannot approve their own request. The named approver is pinned to a specific active R15 user account (username or unique display name), and must hold project owner/reviewer permission or global administrator role.
- Project users with global roles (`admin`, `operator`, `reviewer`, `client`) and project roles (`owner`, `operator`, `reviewer`, `viewer`). Project access is checked server-side on every R15 project operation and the existing active authorization gate is still required.
- Curated starter control crosswalks for ISO/IEC 27001, NIST CSF 2.0, CIS Controls 8.1, OWASP ASVS 5, OWASP API Security Top 10 (2023), and MITRE ATT&CK tactics/selected techniques.
- Assessment snapshots and change classification: fixed, recurring, new and accepted.
- Report approval by a different user than the author, followed by publication using an expiring, revocable, one-time-issued client token. Client routes use an Authorization bearer header, are read-only, and return only approved/published report content. Client users cannot query internal project endpoints, comments, or download raw evidence.
- Dedicated Reporting Center and Client Portal workspaces.

## First-time R15 setup

R15 identity bootstrap is intentionally separate from the existing local-only operator UI.

1. Stop SENTINEL.
2. Set a strong `SENTINEL_REVIEWER_KEY` environment variable before starting the API. Do not commit it to source control or place it in a report.
3. Start the API locally as the normal unprivileged SENTINEL service account. The API remains loopback-only.
4. Create the initial administrator exactly once:

```bash
curl -X POST http://127.0.0.1:8765/api/r15/auth/bootstrap \
  -H "X-Sentinel-Reviewer-Key: $SENTINEL_REVIEWER_KEY" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","display_name":"Assessment Administrator","password":"REPLACE-WITH-A-LONG-UNIQUE-PASSWORD"}'
```

5. Sign in through Reporting Center. The password is stored using PBKDF2-HMAC-SHA256 with a per-user random salt. Session tokens are random, stored as SHA-256 hashes, and expire after 12 days.
6. As administrator, create user accounts. Assign project membership. An administrator can bootstrap their project owner membership using `POST /api/r15/projects/{project_id}/claim-owner`.
7. Keep the reviewer key out of the UI and do not share it with client users.

If no reviewer key is configured, first-admin bootstrap is disabled. There is no default administrator password.

## Report workflow

1. Create normalized findings in Reporting Center or use the existing R6/R7/R10 assessment modules; those source findings are collected into a report snapshot.
2. Attach evidence and ensure evidence SHA-256 references are correct.
3. Record business impact, reproduction steps, remediation and relevant control references.
4. Move remediation through `open → in_progress → remediated → retest_pending` as appropriate.
5. A project owner/reviewer completes a dedicated retest with finding-linked evidence. A fixed result records `verified_fixed`; a failed retest reopens the finding.
6. Risk acceptance is separate from remediation. The named approver must be a different user, must have project owner/reviewer permission, and must match the requested approver name. Acceptance expires and is processed on project findings, risk acceptance, report and comparison reads.
7. Generate a report. The content is a point-in-time snapshot and its SHA-256 is stored.
8. A second user approves the draft. The author cannot approve their own report.
9. An owner/reviewer publishes the approved report to a client label with an expiry. The client token is displayed once; only its hash is stored. Revoke the grant when no longer needed.

## Client portal boundary

- Client API: `GET /api/r15/client/report`, `GET /api/r15/client/report.html`, and `GET /api/r15/client/export/{pdf|html|docx|csv|json}`.
- Pass the issued token in `Authorization: Bearer <token>`; tokens are never accepted in URL paths.
- Only published reports with valid, non-revoked grants are returned.
- The client response strips internal project IDs, finding fingerprints and operator assignment metadata. No comments, project notes, or raw evidence file download endpoints are exposed.
- **The shipped API is deliberately loopback-only.** The client portal is usable from the SENTINEL host and can export a report for secure delivery. Remote client access is not enabled in this build. Do not remove the loopback guard or expose the API directly to the internet. A future remote portal deployment needs a separately reviewed TLS reverse-proxy/identity architecture, network isolation, rate limiting and deployment hardening.

## Compliance and reporting limitations

- Control entries are a curated starter crosswalk, not the complete normative text/catalog of each standard. Confirm exact versions, applicability and control interpretation with the relevant standard owner.
- ATT&CK includes selected tactics and techniques; mappings are human-selected hypotheses, not proof of adversary activity.
- SENTINEL does not claim ISO certification, NIST conformity, CIS implementation-group coverage, OWASP verification or any other compliance status from automated scans.
- Overall risk is a transparent severity-count heuristic (`Critical` if any open critical, otherwise `High`, `Moderate`, `Low`, `Informational`). It is not a formal quantitative risk model and should be reviewed by the assessment lead.
- The unified report currently aggregates R6, R7, R10 and R15 findings. Other module evidence/observations remain available in their workspaces but are not all automatically promoted into the finding register.
- PDF and DOCX are generated with ReportLab and python-docx. CSV formula-like cells are neutralized. HTML content is escaped and client HTML applies a restrictive CSP.
- Evidence is stored locally and hashed; it is not encrypted at rest. The hash detects accidental/tampered content changes but is not an immutable external chain of custody against a host administrator who can modify the filesystem/database.
- User management is local R15 account management. There is no external SSO, MFA, email delivery, notification service, password reset workflow, or enterprise directory integration.
- Existing pre-R15 legacy workspaces remain governed by their previous local-only controls; R15 authentication does not retroactively wrap every legacy route.

## API and tests

R15 endpoints are grouped under `/api/r15`. The R15 API uses bearer sessions and project membership checks. Client routes use separate bearer grants. R15 audit events use the existing tamper-evident audit chain (not immutable against host administrator access).

See `R15_TEST_RESULTS.txt` for the exact executed tests and limitations.
