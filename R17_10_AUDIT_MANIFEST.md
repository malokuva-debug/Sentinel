# SENTINEL AI R17.10 AUDIT1 Manifest

- Version: `17.10.0-audit1`
- Baseline: `SENTINEL_AI_R17_9_DEV1.zip`
- Baseline SHA-256: `eb47cc9498c91abcd7a93e45d11fe8f98a337021aa3ba475322485061d43f735`
- Release class: **AUDIT1 / NOT CERTIFIED / NO-GO**
- Runtime feature changes: none; no schema change.
- Included: cumulative source, existing R3–R17.9 history, R17.10 full source audit, security model, compatibility matrix, installation/upgrade/troubleshooting guides, feature classification and test report.
- Verification: 422 automated tests passed (411 backend + 11 deployment); Python compilation and shell syntax passed.
- Blocking: production frontend build failed due to absent npm dependencies/lockfile; npm dependency install timed out. Clean target installation, Kali/ARM64, actual bwrap plugin runtime, live remote worker/webhooks, browser E2E and independent security review remain unverified.
- Decision: this archive is an audit checkpoint for engineering review, not a final release candidate and not for production deployment.


### AUDIT2 continuation delta
- Hardened frontend installation to require a reviewed npm lockfile and `npm ci`; removed the unlocked install fallback.
- Added lockfile requirement to deployment preflight and regression tests.
- Excluded nested Python bytecode and TypeScript incremental metadata from installer staging.
- The npm registry was unreachable (`EAI_AGAIN`); no lockfile or production bundle is claimed. Release remains NO-GO.
