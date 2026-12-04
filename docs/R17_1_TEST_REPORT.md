# R17.1 DEV2 — Test Report

## Focused security tests

`python -m unittest tests.test_r17_security_boundary -q`

- **31 tests passed**.
- Coverage includes session expiry, fixation resistance, logout revocation, persistent per-account/IP rate limits with atomic concurrent reservation, HttpOnly/SameSite cookie attributes, CSRF, project membership, expired/revoked authorization (including administrator write attempts), exact target scope, operator/reviewer boundaries, client isolation, WebSocket authorization/revocation, DNS pinning/redirect non-follow, IPv4/IPv6 private and metadata blocking, SQL injection and argument-array command-injection resistance, malformed/oversized JSON, evidence filename and MIME validation, archive traversal, standard log masking and AI/audit secret redaction.

## Existing backend regression tests

Executed in five isolated batches with `SENTINEL_TESTING=1`:

| Batch | Test modules | Passed |
|---|---|---:|
| 1 | R16 workflow, R16 API, R12 code security, R10 identity, R8 infrastructure, job engine | 66 |
| 2 | R14 AI, platform, privileged broker, probe, process runner, R13 forensics | 68 |
| 3 | R17.1 security boundary | 31 |
| 4 | R4 API, migrations, R8 API, R5 recon, R15 reporting | 58 |
| 5 | scanner evidence, scope, tool registry, R11 validation, R6 vulnerability, R7 web, wireless core, R9 wireless | 90 |
| **Total** |  | **313 / 313 passed** |
The tests were run in five batches to isolate TestClient/application lifecycle state; no batch reported a failed assertion. The older suite emits non-fatal SQLite `ResourceWarning` messages for unclosed test-fixture connections.

## Additional checks

- `python -m compileall -q backend tests`: PASS.
- OpenAPI: 229 unique paths / 255 API method operations.
- TypeScript `transpileModule` syntax pass: 16 TS/TSX files, 0 syntax diagnostics.
- Local HTTP integration check for pinned transport: connects to the pinned loopback fixture while preserving `Host: example.test`; redirect response is not followed.
- Database backup/restore with schema version 18: PASS through `test_backup_and_reviewer_gated_restore`.
- Repository high-confidence credential-pattern scan: no committed provider token/private-key/bearer-secret match found.
- Runtime `data/sentinel.db` removed from source release; `.env` sample contains only a replacement placeholder.
- Installer/launcher shell syntax: PASS.

## Blocked / not tested

- `npm run build`: BLOCKED because frontend dependencies are absent (`react`, `react-dom`, `lucide-react`, and type packages). The syntax-only pass does not prove a successful TypeScript typecheck or Vite bundle.
- Browser E2E for cookie/CSRF/WebSocket behavior: NOT RUN.
- Kali 2026.3 / ARM64 / wireless hardware / real external security tools: NOT RUN.
- External penetration test and production deployment validation: NOT RUN.
