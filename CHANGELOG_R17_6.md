# Changelog — R17.6 DEV1

## Wireless (R9)
- Added Linux Wi-Fi driver/module/modalias and firmware-file inventory.
- Added read-only BlueZ GATT service object inspection for already-connected devices with resolved services.
- Added PCAP/PCAPNG header and section metadata validation before offline parsing.
- Added firmware/driver metadata to the hardware inventory endpoint.

## Source security and supply chain (R12)
- Expanded static heuristic rules to JavaScript, TypeScript, Java, C, C++, Go, Rust and C# alongside Python.
- Added confidence, source-line evidence and explicit false-positive suppression lifecycle.
- Added CycloneDX and SPDX JSON structural validation.
- Added npm/Cargo/Poetry/Pipfile/go.sum/Composer lockfile parsing and transitive package indicators where lockfile structure exposes them.
- Added offline vulnerability matching against supplied advisory records and provenance limitations.
- Added firmware filesystem signatures, in-memory dpkg/opkg/apk package metadata, OS release metadata and advisory correlation.

## Reverse engineering
- Added version/path/sandbox readiness discovery for Ghidra, GDB and radare2.
- Added isolated static analysis execution path requiring bubblewrap; fail-closed when sandbox is absent.
- Added bounded wall-clock, CPU, address-space, output-file and file-descriptor limits.
- Uploaded sample binaries are never launched.

## Compatibility
- Backend API and frontend package version: 17.6.0-dev1.
- SQLite schema remains version 20.
