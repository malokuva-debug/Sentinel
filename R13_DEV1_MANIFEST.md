# SENTINEL AI R13 DEV1 Manifest

- Base: `SENTINEL_AI_R12_DEV1.zip` (inspected and ZIP-integrity verified)
- Version: `13.0.0-dev1`
- SQLite schema: 13 (additive migration)
- New backend: `backend/app/purple_forensics_r13.py`
- New frontend: `frontend/src/PurpleForensicsWorkspaceR13.tsx`
- New tests: `tests/test_purple_forensics_r13.py`
- New docs: `docs/R13_PURPLE_TEAM_FORENSICS.md`
- New tables: `r13_cases`, `r13_evidence`, `r13_custody`, `r13_events`, `r13_attack_mappings`, `r13_detection_rules`, `r13_remediation_links`, `r13_edr_outcomes`
- API namespace: `/api/r13`
- Original evidence remains unmodified after acquisition; working-copy SHA-256 verification required for export.
- SIEM/EDR integrations are structured/manual, not live provider connectors.
- Windows EVTX binary parser not included.
