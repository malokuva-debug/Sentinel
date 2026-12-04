# SENTINEL Wireless Lab — R9

## Status

R9 extends the retained R3+ wireless implementation with a project-scoped hardware and wireless workspace, reviewer-approved exact-device permissions, evidence persistence and offline file analysis. This is a development checkpoint, not a certification of every radio chipset or device family.

## Preserved R3+ behavior

- `GET /api/wireless/adapters` retains Wi-Fi interface and BlueZ controller inventory.
- `GET /api/wireless/wifi` retains cached NetworkManager AP observations.
- `POST /api/wireless/bluetooth/discover` remains as a compatibility endpoint, but in R9 it returns BlueZ's cached device list only; it no longer starts an unscoped radio inquiry.
- Existing `wireless_assets` reviewer approvals, expiry/revocation checks and exact-device Bluetooth inspect/pair/connect endpoints remain available.
- Existing pairing is delegated to BlueZ and the host pairing agent; SENTINEL does not bypass PIN/passkey confirmation, set trust, or auto-reconnect.

## R9 hardware inventory

`GET /api/r9/hardware` reports Linux sysfs Wi-Fi interfaces, driver symlink and PCI/USB vendor/device IDs where exposed; `iw list` monitor-mode capability reports; BlueZ controller list; `lsusb` device enumeration; and tool readiness for tshark/dumpcap and common SDR/NFC utilities.

Capability evidence is qualified:

- `driver_reports_supported` means the installed driver lists the feature. It is not a successful operational test.
- `driver_does_not_report_support` means `iw list` did not advertise monitor mode.
- `unknown` is used when evidence is missing.
- Packet injection is never tested and remains `unknown`.
- Chipset, antenna, SDR and NFC capability are not inferred solely from a USB/PCI label. USB candidate detection is not proof of driver support or successful device operation.

The hardware adapter currently targets Linux/Kali. No Windows hardware provider is claimed.

## Wi-Fi inventory and review

`GET /api/r9/wifi` uses `nmcli ... --rescan no`: cached NetworkManager observations only. SSID, BSSID, channel, frequency, signal and advertised security are recorded when supplied. Authentication mode is inferred only when the advertised metadata explicitly identifies PSK/EAP/802.1X; otherwise it remains `unknown`. Encryption is reported only when a cipher token is present. Channel utilization is added only when `iw survey dump` exposes active/busy counters for the matching frequency; otherwise it remains `unknown`.

R9 can persist historical observations for a reviewer-approved exact BSSID and provide an advertised-security review. OPEN/WEP/legacy WPA indicators produce conservative recommendations. This is not a full AP configuration audit: it does not authenticate to an AP, inspect its administrative settings, measure channel utilization, test protected management frames, or assess client isolation. Operator-supplied configuration reviews remain unverified evidence.

## Bluetooth

- BlueZ controller inventory and cached device list are read-only.
- R9 active bounded discovery is available only through `/api/r9/projects/{project_id}/bluetooth/discover`, with an approved exact controller asset, `discover` permission, named operator and typed confirmation. Controller selection and inquiry run inside the same `bluetoothctl` process.
- `inspect`, `pair` and `connect` require an approved exact peripheral asset and the corresponding operation. Pairing remains under the OS pairing agent.
- BlueZ `info` properties and advertised UUIDs are available through the permission-gated service inspection endpoint.
- Full GATT characteristic discovery/read is not yet implemented; the API returns HTTP 501 after permission and confirmation checks and records the attempt without interacting with the device. GATT writes are not implemented.
- Disconnection/adapter loss returns an error; SENTINEL does not silently reconnect or trust a device.

## Packet analysis

`POST /api/r9/projects/{project_id}/captures/analyze` accepts PCAP/PCAPNG up to 32 MiB and requires a capture permission, exact asset, operator and typed confirmation. The backend validates the file signature and uses `tshark -r` offline for protocol hierarchy and I/O statistics if installed; the original imported file is retained under the local R9 evidence directory with restrictive file permissions and can be exported by its project-scoped download endpoint. Wireshark and tshark availability are reported; the analysis adapter uses tshark CLI, not GUI automation. No live capture is started, no credential extraction/decryption is performed, and no payload replay or injection is available. Capture metadata, SHA-256 and analysis are stored; `GET /api/r9/projects/{project_id}/captures/{capture_id}` returns the evidence record for export.

## SDR

The hardware inventory recognizes common SDR USB description candidates and reports tool readiness. It does not claim that a receiver works. An authorized, permission-gated offline import of unsigned 8-bit interleaved I/Q samples supports a 256-point FFT averaged over up to 256 blocks (`POST /api/r9/projects/{project_id}/sdr/analyze-iq`). If `rtl_sdr` is installed, a separate exact-serial permission-gated endpoint can capture 65,536 complex samples using a fixed receive-only command (`POST /api/r9/projects/{project_id}/sdr/receive`); sample rate and center frequency are bounded and no arbitrary command options are accepted. This RTL-SDR path is not physically tested in this build. Other SDR families remain inventory-only. No transmission or demodulation of protected services is implemented.

## NFC/RFID and IoT

NFC/RFID reader candidates are detected by USB enumeration only. Manual, permission-gated test-tag metadata/inventory records can be stored as unverified operator evidence. Live tag interrogation is not integrated. Credential cloning, emulation, card duplication and access-control bypass are prohibited.

IoT supports manual, permission-gated inventory/configuration review evidence. Protocol-native interrogation, firmware extraction, device control and configuration writes are not implemented.

## Permission and audit model

R9 permissions are stored in `r9_device_permissions` and bind all of:

1. active R5 project and its approved, unexpired authorization document;
2. exact project-linked asset and exact device identifier;
3. one explicitly permitted operation;
4. independent reviewer identity authenticated with `SENTINEL_REVIEWER_KEY` (document uploader cannot approve their own document);
5. named operator and typed operation-specific confirmation at execution.

The permission API checks the current document status and expiry on each request. Revoking a permission or authorization document blocks subsequent actions. Operator identity is a required named audit field but is self-declared in this DEV1 build; there is no SSO/MFA identity binding. `SENTINEL_REVIEWER_KEY` is a local reviewer gate, not an enterprise identity system. Every executed action records a hash of the confirmation, operator, exact identifier, outcome and evidence reference in `r9_device_activity` and the tamper-evident audit chain. The audit chain is tamper-evident, not immutable against a host administrator with direct database control.

Exact device registration is itself reviewer-key gated: `POST /api/r9/projects/{project_id}/assets/register`. It does not broaden a project's scope or authorize any operation; each operation still requires its own permission grant.

## Key endpoints

- `GET /api/r9/coverage`
- `GET /api/r9/hardware`, `/api/r9/wifi`, `/api/r9/sdr`
- `POST /api/r9/projects/{id}/assets/register`
- `POST /api/r9/projects/{id}/permissions`, `GET .../permissions`, `POST .../permissions/{permission_id}/revoke`
- `POST /api/r9/projects/{id}/wifi/record`, `POST .../wifi/security-review`, `GET .../wifi/history`
- `POST /api/r9/projects/{id}/bluetooth/discover`, `/bluetooth/action`, `/bluetooth/services`
- `POST /api/r9/projects/{id}/captures/analyze`, `GET .../captures`, `GET .../captures/{capture_id}`
- `POST /api/r9/projects/{id}/sdr/analyze-iq`, `POST .../sdr/receive` (RTL-SDR receive-only)
- `POST /api/r9/projects/{id}/inventory/record`, `GET .../activity`

## Explicitly not implemented / prohibited

No Wi-Fi deauthentication, jamming, credential capture, rogue AP workflows, unauthorized packet injection, Bluetooth impersonation, pairing bypass, arbitrary GATT writes, NFC/RFID credential cloning/emulation, SDR transmission, destructive IoT actions or configuration writes. Live SDR acquisition, full GATT browser, live NFC tag reader, channel utilization, antenna detection, and protocol-native IoT audits remain future work.
