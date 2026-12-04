# SENTINEL AI R9 DEV1 — Wireless and Hardware Lab

- Base archive: `SENTINEL_AI_R8_DEV1.zip`; full R3–R8 source inspected before edits.
- Migration: schema 9, additive only; R3–R8 tables/data preserved.
- API version: `9.0.0-dev1`; frontend package version: `9.0.0-dev1`.
- New backend: `backend/app/wireless_r9.py`.
- Existing wireless backend: `backend/app/wireless.py` retained; R9 hardens active discovery to exact controller selection in a single BlueZ process. Legacy discovery endpoint now returns cached device entries.
- New UI: `frontend/src/WirelessLabR9.tsx`; integrated into the existing Wireless Lab navigation.
- New migration: `r9_device_permissions`, `r9_device_activity`, `r9_wifi_observations`, `r9_capture_analysis`, `r9_inventory`.
- New tests: `tests/test_wireless_r9.py`; full regression suite: 132 tests passed, detailed in `R9_TEST_RESULTS.txt`.
- No new Python dependencies.

## Implemented

Linux hardware inventory; cached Wi-Fi observations and security heuristics; exact reviewer registration and per-operation permissions; BlueZ controller/device metadata and approved discovery/inspect/pair/connect; offline PCAP/PCAPNG protocol summary with tshark when installed; offline unsigned-8-bit-IQ FFT spectrum plus bounded permission-gated RTL-SDR receive-only capture; NFC/USB/SDR candidate enumeration; manual IoT/NFC inventory evidence; audit records and evidence persistence.

## Known limitations

Full frontend `npm run build` is not verified because React/Lucide/node_modules are unavailable in the build environment. Physical Kali, Wi-Fi/Bluetooth adapters, SDR, NFC readers and actual BlueZ hardware have not been tested. GATT characteristic browse/read/write, non-RTL SDR live acquisition, live NFC tag reading, Windows hardware provider, antenna detection and protocol-native IoT audits are not implemented. The RTL-SDR receive adapter is mocked in tests and has not been physically tested. Channel utilization is available only when driver survey counters exist. Packet injection capability is never tested. Monitor-mode is a driver report only. See `docs/WIRELESS_LAB.md`.
