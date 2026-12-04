# Scope, authorization, and safety model

SENTINEL is for systems the operator owns or has explicit written authorization to assess.

## Mandatory controls

- A project has an explicit allowlist of exact hosts, IPs, CIDRs, SSIDs/AP identifiers, and Bluetooth device identifiers as applicable, plus exclusions and an expiry.
- No wildcard expansion or automatic scanning of discovered assets. Discovery results are candidates; the operator must add them to scope.
- Every active module declares its traffic profile, rate, timeout, and side-effect class before execution.
- Active actions require explicit approval. Destructive, disruptive, persistence, credential theft, data extraction, deauthentication/jamming, and unauthorized access workflows are out of scope.
- Every subprocess uses argument arrays (never shell interpolation), hard timeouts, bounded output, cancellation, and an audit record.
- Redirects and secondary requests must be revalidated against scope. DNS resolution must not allow an out-of-scope address to bypass the scope gate.
- The AI receives collected evidence as untrusted data. It cannot run shell commands, change scope, approve actions, or initiate scans.
- Secrets and credentials are redacted before model prompts and reports. Local model inference is preferred; no external model endpoint without explicit opt-in.
- API/UI bind to loopback by default. Remote access requires deliberate secure configuration, authentication, TLS, and network restrictions.

## Wireless rules

Wi-Fi discovery is limited to publicly advertised radio metadata and configuration posture. Do not implement password cracking, handshake capture, deauthentication, jamming, rogue AP impersonation, client interception, or bypass of network access controls.

Bluetooth discovery is limited to nearby advertisement/device metadata and safe inventory. Do not implement unauthorized pairing, exploit delivery, device takeover, covert tracking, or extraction of device/user data.

## Existing local inventory helper

`tools/local_radio_inventory.py` reads NetworkManager's cached Wi-Fi scan list, performs a bounded Bluetooth discovery inquiry, reads the local neighbor cache, and optionally runs Nmap host discovery against a private range no larger than 256 addresses. It does not run port scans. Subnet discovery requires an explicit authorization flag and exact confirmation phrase.

## Certified authorization evidence gate (required before active wireless work)

See [AUTHORIZATION_GATE.md](AUTHORIZATION_GATE.md). Uploaded documents remain `pending` until an authenticated, independent reviewer verifies the issuer/signature and exact scope. A document upload is not self-authenticating. The uploader cannot approve their own document. If reviewer authentication and verification are not configured, pairing, connection, and active wireless testing stay disabled.

Pairing and connecting require explicit, separate permission for the exact Bluetooth device identifier and the specific action. The normal OS pairing/passkey/consent flow must remain intact; SENTINEL must never bypass it. Per-device operator confirmation is required immediately before the operation.

### Wireless operations
Wireless discovery is inventory-only. Wi-Fi inventory reads NetworkManager's cached AP observations. Bluetooth discovery is bounded and does not pair or connect. Pairing and connection are available only for an exact Bluetooth MAC address registered by an independent human reviewer against an approved, unexpired authorization document with the specific operation listed. Each action requires a fresh exact confirmation phrase and operator identity. The OS pairing agent handles passkeys; SENTINEL does not bypass or capture them. Wi-Fi asset approvals currently permit inventory only.
