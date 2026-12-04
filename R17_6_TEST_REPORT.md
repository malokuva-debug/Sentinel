# R17.6 DEV1 Test Report

## Environment
- Linux x86_64, Python 3.13, SQLite.
- Test execution used `SENTINEL_TESTING=1` because the development container runs as root; the production unprivileged-user guard remains unchanged.

## Focused tests
- R9 wireless + R12 code-security historical tests and R17.6 tests: **49/49 passed**.
- New R17.6 test cases include all nine requested language families, source-line/confidence metadata, explicit false-positive suppression, CycloneDX/SPDX structural validation, npm lockfile transitive package recognition, firmware filesystem signatures, PCAP/PCAPNG header validation, GATT disconnected-device refusal, driver metadata missing-platform handling and reverse-analysis sandbox fail-closed behavior.

## Full backend regression
- **370/370 tests passed across 31 test modules**, executed in six bounded batches to avoid the environment's command-window limit.
- Batch counts: 116 + 53 + 31 + 29 + 65 + 76 = 370.
- A monolithic `unittest discover` invocation exceeded the command window and is not reported as a successful one-shot run.
- Python `compileall`: PASS.
- OpenAPI route checks: R9 hardware/GATT routes and R12 SBOM validation/reverse-analysis routes present.

## Tool/hardware observations
- No physical wireless equipment or approved test-network target was contacted.
- No Ghidra, GDB or radare2 analysis was run against a sample in this build environment. Sandbox absence is tested and fails closed.
- No firmware image from a device was supplied; benign synthetic archive fixtures were used for parser tests.
- Live external advisory feeds were not queried.

## Build status
- Frontend dependencies are present in package metadata but were not installed in this offline build environment. Full TypeScript/Vite build and browser E2E remain unverified.

## Decision
R17.6 DEV1 is a backend-tested development checkpoint. The requested integrations have bounded implementations and documented limitations, but live wireless, controlled reverse-engineering tool and official schema-validation lab verification remains outstanding. Not production-certified.
