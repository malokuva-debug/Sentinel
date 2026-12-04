# SENTINEL AI R15 DEV1 Manifest

- Version: 15.0.0-dev1
- Database schema: 16 (migrations 15 + 16) (additive migration from R14)
- Base checkpoint: SENTINEL AI R14 DEV1
- New backend module: `backend/app/reporting_r15.py`
- Main API additions: R15 authentication, users, project memberships, findings, comments/history, retests, evidence, risk acceptance, compliance mapping, report generation/exports/approval/publication, client portal, snapshots/comparison.
- New frontend workspaces: `ReportingCenterR15.tsx`, `ClientPortalR15.tsx`
- Updated frontend integration: `App.tsx`
- New migration tables: 13 R15 tables (`r15_users`, `r15_sessions`, `r15_project_members`, `r15_findings`, `r15_finding_comments`, `r15_finding_history`, `r15_evidence`, `r15_compliance`, `r15_risk_acceptance`, `r15_external_compliance`, `r15_reports`, `r15_client_tokens`, `r15_assessment_snapshots`).
- New test suite: `tests/test_reporting_r15.py`
- Python dependencies added: ReportLab 4.4.9 and python-docx 1.2.0.
- Security boundary: local-only API remains in force; R15 client access is read-only and token-based, but remote hosting is not enabled.
