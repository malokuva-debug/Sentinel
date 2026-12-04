# R17.22 DEV1 — 2026-12-03

- Added strict AWS STS account/principal binding, Azure CLI tenant binding, and GCP project identity/ACTIVE-state binding to existing read-only identity collection.
- Added provider identity and evidence-hash provenance summaries; no provider credentials are accepted or persisted by these helpers.
- Retained the R10 independent reviewer permission and exact operator confirmation gates.
- Advanced autonomous assessment acceptance profile to v6/revision 6; existing acceptances require fresh preview and acceptance.
- Added eight focused provider identity/provenance tests and documentation.
- No schema migration. Live provider connectivity was not exercised; no production readiness claim is made.
