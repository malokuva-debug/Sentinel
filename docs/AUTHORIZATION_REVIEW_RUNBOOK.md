# Authorization document review runbook

## Current implementation boundary

This release adds PDF intake, SHA-256 recording, pending/approved/rejected states, expiry checks, exact-host matching, a separate reviewer-key protected decision endpoint, and an uploader/reviewer name mismatch check. It does **not** cryptographically validate PDF signatures, verify an issuer with an external registry, provide reviewer accounts/MFA, or prove the truth of a submitted document. A qualified human reviewer must independently contact the issuer using a trusted channel and inspect the signed engagement. Treat the feature as a controlled manual-review workflow, not automated certification.

## Configure reviewer key

```bash
cd ~/sentinel-ai
mkdir -p data
cp config/reviewer.env.example data/reviewer.env
openssl rand -hex 32
nano data/reviewer.env
chmod 600 data/reviewer.env
```

Put the generated random value after `SENTINEL_REVIEWER_KEY=`. Keep `data/reviewer.env` private; it is ignored by Git. Restart SENTINEL after changing it. Do not share this key with the uploader.

## Review a pending document

The UI uploads the PDF and displays a document ID. A separate reviewer should inspect the original document and verify the issuer, signature, client authority, engagement, exact hostname, permitted operations, exclusions and expiry out-of-band. Then use (first run `source data/reviewer.env` in the reviewer's terminal so the key is available to `curl`):

```bash
curl -X POST http://127.0.0.1:8765/api/authorizations/ID/review \
  -H "X-Sentinel-Reviewer-Key: $SENTINEL_REVIEWER_KEY" \
  -F decision=approved \
  -F reviewer='Independent Reviewer Name' \
  -F notes='Issuer verified by callback to known client contact; signed scope and expiry checked.'
```

Use `decision=rejected` when not approved. A reviewed document cannot be edited or re-reviewed; upload a new copy for a new review. The reviewer name must differ from the uploader name. This name comparison is an audit safeguard, not strong identity proof.

## What this release enforces

- Only PDF files with a PDF header are accepted; maximum size 10 MiB.
- The file SHA-256, issuer, engagement reference, exact host and expiry are recorded.
- Upload status is pending and grants no scan permission.
- Approval endpoint requires the configured reviewer secret.
- Uploader name cannot equal reviewer name.
- Target registration requires approved, unexpired evidence and exact host match.
- Scan start re-checks approval state, expiry and target host.
- Legacy targets that only have an attestation are blocked from new scans and must be re-registered.

## Not yet enforced / future release

Per-operation permissions (Wi-Fi discovery, Bluetooth pairing, Bluetooth connection, GATT inspection, active tests), device-identifier scope (BSSID/Bluetooth identity/serial), cryptographic signature validation, malware scanning, encryption at rest, reviewer accounts/MFA, immutable external audit storage, and revocation during an already-running process are not implemented. Consequently, this release does not enable Bluetooth pairing or connection.

## Revoke an approval

A reviewer can revoke an approved document. SENTINEL blocks subsequent target registration/scan starts and requests cancellation of queued or running scans tied to that document:

```bash
curl -X POST http://127.0.0.1:8765/api/authorizations/ID/revoke \
  -H "X-Sentinel-Reviewer-Key: $SENTINEL_REVIEWER_KEY" \
  -F reviewer='Independent Reviewer Name' \
  -F notes='Client withdrew authorization; stop all assessment activity.'
```

The cancellation is asynchronous; verify the scan status in the dashboard. This release does not guarantee instantaneous interruption of an individual external process.
