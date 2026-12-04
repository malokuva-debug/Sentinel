# SENTINEL AI R9 DEV1

R9 introduces the Wireless and Hardware Lab while retaining R3+ wireless APIs and data. The frontend now includes Hardware Inventory, Wi-Fi Inventory, Bluetooth Explorer, Capture Analyzer, SDR, NFC/RFID, IoT, and Permissions & Audit workspaces.

The additive schema-9 migration records exact-device permissions, operator activity, Wi-Fi observation history, capture analysis and manual inventory evidence. Every sensitive operation is bound to an approved project authorization, reviewer-approved exact asset, operation, named operator and typed confirmation. Revocation/expiry are rechecked at execution.

Offline PCAP/PCAPNG analysis uses tshark when available. Offline unsigned 8-bit I/Q files can be analyzed with a bounded FFT and rendered spectrum bins. These imports do not start a capture or radio receiver.

**R9 DEV1 is a development checkpoint, not a fully integrated hardware certification.** Full GATT, live SDR and NFC integrations and native IoT audits remain outstanding. No prohibited RF/Bluetooth attack functions or configuration writes are included.
