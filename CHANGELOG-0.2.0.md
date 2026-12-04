# SENTINEL AI Pro Plus — engineering update 0.2.0

## Added
- PDF authorization evidence intake (10 MiB limit, PDF header check, SHA-256, local restricted file permissions).
- Pending/approved/rejected/revoked authorization states.
- Separate reviewer-key protected approval and revocation endpoints.
- Uploader/reviewer name mismatch check.
- Exact-host and expiry checks at target registration and scan start.
- Revocation requests cancellation of queued/running scans linked to the authorization.
- Frontend authorization PDF upload and metadata fields.
- Reviewer setup and manual verification runbook.

## Security limitations
- No cryptographic PDF signature validation or external issuer verification.
- Reviewer identity is a supplied name plus shared reviewer secret; no user accounts or MFA.
- Per-operation permissions and wireless asset identifiers are not implemented.
- Bluetooth pairing/connection and GATT inspection remain unimplemented.
- Document storage is access-restricted but not encrypted at rest.
- Revocation cancellation is asynchronous and cannot guarantee instantaneous process termination.
- Frontend production build and full API integration tests were not run in this environment.

## R4 development candidate
See `CHANGELOG-R4.md` for the R4 implementation, preserved R3 functionality, verification results and remaining platform release gates.
