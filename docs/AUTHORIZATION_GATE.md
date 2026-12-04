# SENTINEL AI — Authorization Evidence & Wireless Access Gate

## Product rule

SENTINEL must never pair with, connect to, authenticate to, or actively test a nearby device merely because it is discoverable. A signed authorization document is required before any active operation. Discovery/inventory and active operations are separate permission classes.

## Required workflow

1. Create an assessment project and identify the legal entity commissioning the work.
2. Upload the original authorization document (PDF preferred). Preserve the original file; calculate SHA-256; record upload time, uploader identity, project, and document metadata.
3. Extract and display the proposed scope for human review. Do not trust OCR or AI extraction as proof.
4. Require a designated reviewer to inspect the document and independently verify the signer/issuer using a trusted contact channel. A document upload alone is not proof of authenticity.
5. Reviewer records approve/reject, reviewer identity, timestamp, rationale, and document hash. Approval must be explicit; no automatic approval by AI.
6. Convert approved scope into exact asset identifiers and allowed operations, with start/end times and exclusions. No wildcard scope.
7. Before each active operation, re-check approval status, expiry, exact asset identifier, operation type, and exclusions. Pairing, connecting, service enumeration, and security testing are separate permissions.
8. Log every attempt and result in an append-only audit trail. Revocation immediately blocks future operations.

## Evidence fields

- Client / legal entity name and engagement reference
- Authorized representative and verifiable signature / issuer
- Assessor / operator identity or company
- Exact device identifiers (Bluetooth address/identity, serial number, asset tag); exact Wi-Fi SSID/BSSID and network ranges where relevant
- Explicitly permitted actions: discovery, pairing, connection, service inventory, configuration audit, vulnerability testing
- Explicit exclusions and prohibited actions
- Start date, expiry date, time zone
- Emergency contact and rules of engagement
- Original document SHA-256 and reviewer decision record

## Pairing and connection policy

- No pairing or connection while evidence is missing, pending, rejected, expired, revoked, or out of scope.
- A valid document must explicitly authorize pairing/connection; generic permission to perform a penetration test is insufficient for these actions.
- Pair/connect is limited to the exact device identifiers listed in the approved scope. No connecting to every device discovered nearby.
- Require a per-device, per-action operator confirmation immediately before execution, in addition to document approval.
- Use normal OS pairing flows. Do not bypass pairing prompts, PIN/passkey checks, user consent, device protections, or access controls.
- Never attempt stealth pairing, forced pairing, exploit-based pairing, credential guessing, device takeover, or extraction of personal data.
- A failed or denied OS pairing request is a hard stop, not a reason to try another method.

## Security and privacy controls

- Store documents encrypted at rest with restrictive filesystem permissions; never serve raw storage paths.
- Enforce file-size limits and allowlisted MIME/signature checks; scan uploads for malware before review.
- Keep evidence out of Ollama prompts and ordinary reports unless explicitly redacted and necessary.
- Retain documents only for the configured engagement retention period; support secure deletion after legal hold checks.
- Use authenticated reviewer accounts with MFA for approval. The uploader cannot approve their own evidence.
- Keep reviewer credentials separate from the local scanner process. If no trusted reviewer/authentication service is configured, active wireless actions remain disabled.
- AI may summarize scope for reviewer convenience but cannot authenticate signatures, approve evidence, or unlock actions.

## Implemented in this release

The current code accepts PDF uploads (10 MiB maximum), records SHA-256 and exact hostname/issuer/engagement/expiry metadata, leaves them pending, and requires a reviewer-key protected approval endpoint. It blocks same-name uploader/reviewer decisions, requires approved unexpired exact-host evidence when registering a target, and re-checks that evidence at scan start. This is a manual-review gate only; the name check is not strong identity verification. See `AUTHORIZATION_REVIEW_RUNBOOK.md`.

Not yet implemented: cryptographic PDF signature validation, external issuer verification automation, reviewer accounts/MFA, per-operation permissions, exact wireless device IDs, encrypted document storage, malware scanning, immutable external audit storage, or Bluetooth pairing/connection.

## Important limitation

A PDF, certificate, or uploaded letter cannot by itself prove that it is genuine or that the uploader is the authorized party. SENTINEL must treat it as unverified evidence until a qualified human reviewer independently verifies it. Legal requirements vary by jurisdiction; this workflow is a technical control, not legal advice.

## Release acceptance tests

- Missing/pending/rejected/expired/revoked document blocks every active operation.
- Device identifier mismatch blocks the operation.
- Action not explicitly authorized blocks the operation (e.g. discovery permission does not imply pairing).
- Scope edits invalidate prior approval and require re-review.
- Uploader cannot approve own document.
- AI output cannot change approval state.
- CLI, API, UI, and background workers all call the same authorization gate.
- Revocation blocks queued work before execution.
- Every allow/deny decision is audited with project, asset, action, evidence hash, and reviewer.

Revocation endpoint: `POST /api/authorizations/{id}/revoke` with the reviewer key. It marks the document revoked and requests cancellation of queued/running scans for targets linked to it. Cancellation is asynchronous and is not a guarantee of instantaneous interruption of an already-running external process.
