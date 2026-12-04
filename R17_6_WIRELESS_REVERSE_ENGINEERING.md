# SENTINEL R17.6 DEV1 — Wireless, Source Security and Reverse Engineering

## Baseline
- Continued from the R17.5 DEV1 source archive; R9 and R12 modules and their API routes were inspected before changes.
- Existing R17.5 modules, schema and orchestration are preserved. No database migration is required (schema remains 20).
- All R9 operations remain exact-device/project-authorization gated. R17.2 jobs retain independent reviewer approval where used.

## R9 wireless additions
- Linux sysfs driver/module/modalias and firmware-file metadata inventory. Firmware version is explicitly unknown when the driver does not expose it.
- Wi-Fi chipset labels remain OS-reported (PCI/USB); not presented as verified functional chipset certification.
- Driver-reported monitor-mode capability remains report-only; SENTINEL does not change interface mode.
- Existing BlueZ metadata/advertised UUID inspection extended with read-only GATT service object-tree inspection only when the device is already connected and services are resolved. No pairing, connection initiation, characteristic-value reads or writes occur in this path.
- PCAP/PCAPNG header validation includes magic, minimum length and PCAPNG section byte-order/block-length checks before offline analysis.
- Existing cached Wi-Fi inventory, offline tshark analysis, IQ analysis and bounded receive-only RTL-SDR path are retained.
- Prohibited: deauthentication, jamming, credential theft, unauthorized injection, rogue AP attacks, Bluetooth impersonation/pairing bypass, SDR transmit.

## R12 source and supply-chain additions
- Pattern rules cover Python, JavaScript, TypeScript, Java, C, C++, Go, Rust and C#.
- Findings include rule IDs, severity, confidence, source path/line, redacted source-line evidence, remediation and explicit open/suppressed lifecycle state.
- False-positive suppressions are exact rule/path/line entries with a reviewer-supplied reason; suppressed findings remain in the result rather than being deleted.
- CycloneDX 1.4/1.5/1.6 and SPDX 2.x JSON structural validation, component inventory and license-field inventory.
- Lockfile parsing for npm package-lock, pnpm/yarn basic records, Cargo.lock, Poetry.lock, Pipfile.lock, go.sum and Composer lock. Transitive/direct status is only asserted when the lockfile format/path supports it; otherwise it is marked unknown.
- Advisory enrichment matches explicitly supplied advisory exports. It does not claim a live OSV/NVD feed query; semantic version-range evaluation is not implemented.
- Firmware metadata adds SquashFS/UBI/JFFS2/EXT/YAFFS/F2FS/CramFS signature candidates, in-memory package database parsing for dpkg/opkg/apk, os-release metadata and package/advisory correlation. No extraction, mounting or firmware execution.

## Reverse engineering tool integration
- Tool discovery reports executable path, version probe, headless availability and bubblewrap sandbox readiness for Ghidra, GDB, radare2/r2 and bubblewrap.
- Static GDB/radare2 and Ghidra headless paths run only inside bubblewrap with unshared namespaces/network, bounded wall-clock timeout and an isolated temporary workspace. The sample is never launched as a program.
- If bubblewrap is missing, analysis fails closed with `sandbox_unavailable`; no host-side fallback occurs.
- Ghidra headless integration requires `GHIDRA_HOME/support/analyzeHeadless`; version and installation-specific support still require target-host validation.

## Tests
- New focused tests cover multi-language findings, line evidence/confidence, false-positive suppression, CycloneDX/SPDX validation, npm transitive lockfile parsing, firmware filesystem signatures, PCAP/PCAPNG header validation, driver inventory missing-platform behavior, GATT disconnected-device fail-closed behavior and reverse-analysis sandbox absence.
- Focused R9/R12 tests: 48 passed after adding R17.6 tests (the full historical R9/R12 test modules plus the new R17.6 module).
- Full backend suite executed in bounded batches with `SENTINEL_TESTING=1`: 370 tests passed across 31 test modules. The monolithic discovery run exceeded the command window and is not claimed as a single successful run.
- Python compileall: PASS.
- OpenAPI: R12 SBOM validation and reverse-analysis routes present; R9 hardware/GATT routes present.

## Not yet production-certified
- This development host is not a physical wireless lab: no physical chipset, firmware, Bluetooth controller/GATT peripheral or approved test network was available for live hardware verification.
- Ghidra/GDB/radare2 tool execution was not demonstrated on a controlled firmware/executable sample in this environment. The sandbox-missing fail-closed path was tested. A real isolated lab is required to certify each tool.
- CycloneDX/SPDX checks are structural validators, not official upstream JSON-schema validation.
- Lockfile coverage is parser-based; full resolver semantics and registry signature/attestation verification are not claimed.
- Advisory enrichment is offline against supplied records; no live vulnerability feed queried.
- Firmware package DB parsing is best-effort for supported package database formats. SquashFS/UBI/etc. filesystem contents are not unpacked.
- Windows/macOS wireless enumeration, ARM64, packaged Electron, frontend build and browser E2E remain unverified.

## Exact next action
1. Run R17.6 against an isolated lab with supported Wi-Fi chipsets and a pre-connected test Bluetooth peripheral; validate driver-reported capabilities, firmware metadata and GATT service tree.
2. Provision a disposable bubblewrap host with pinned Ghidra, GDB and radare2 versions; analyze benign ELF/PE firmware samples and verify output/error/timeout/resource-limit handling.
3. Validate SBOM output against official CycloneDX/SPDX schemas and add trusted OSV/NVD advisory feeds with rate limits and provenance.
4. Expand firmware filesystem support using a disposable, no-network extraction sandbox (e.g. unsquashfs/ubi_reader) with strict archive/resource limits.
5. Run frontend dependency-enabled build and browser E2E; test on Kali, Debian, Windows and ARM64.

**Release classification:** R17.6 DEV1 development checkpoint. Backend regression passed, but external hardware/tool controlled-environment verification is incomplete. Not production-certified.
