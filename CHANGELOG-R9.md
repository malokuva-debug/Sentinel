# Changelog — R9

## 9.0.0-dev1
- Preserved R3+ wireless backend and authorization data.
- Added schema-9 tables for device permissions/activity, Wi-Fi history, capture analysis and inventory.
- Added Linux Wi-Fi/USB/BlueZ inventory and driver-reported monitor-mode capability evidence; packet injection remains untested/unknown.
- Added reviewer-gated exact-device registration and operation permissions.
- Hardened Bluetooth discovery to require an exact approved controller and use one BlueZ process; legacy discovery endpoint now returns cached devices only.
- Added permission-gated Bluetooth inspect/services/pair/connect; GATT adapter remains unavailable and GATT writes disabled.
- Added cached Wi-Fi security heuristics and historical observations.
- Added offline PCAP/PCAPNG tshark analysis and offline unsigned 8-bit I/Q FFT/spectrum bins.
- Added manual NFC/RFID and IoT inventory evidence workflows.
- Added Wireless Lab UI tabs and R9 documentation/tests.

R10 builds on R9 while retaining the complete wireless/hardware workspace and its schema/data. See `CHANGELOG-R10.md`.
