# SENTINEL AI R10 DEV1 — Identity and Directory Security

- Base: complete `SENTINEL_AI_R9_DEV1.zip` source inspected; R3–R9 functionality preserved.
- Schema migration: additive migration 10; prior data and migrations retained.
- API/frontend version: `10.0.0-dev1`.
- New backend: `backend/app/identity_r10.py`.
- New frontend: `frontend/src/IdentityWorkspaceR10.tsx`; integrated as **Identity & Directory Security**.
- New tables: normalized principals, groups, resources, graph edges, policy evidence, findings, remediation tracking, exact-target permissions and operator activity.
- Supported read-only CLI integrations: Azure CLI tenant-verified user listing, AWS IAM account-verified authorization details, GCP project IAM policy and fixed local Windows PowerShell inventory including local users/groups, Administrators membership, password-policy output and RDP registry state (Windows execution unverified).
- Active Directory supports read-only LDAPS inventory via ldapsearch/GSSAPI using the existing Kerberos ticket, plus approved JSON export import. GPO policy settings, AD CS template collection and Kerberos policy validation remain outstanding.
- Full backend regression suite: 147 tests passed. Frontend TSX syntax transpilation: 9 files, zero syntax errors. Backend tests include provider parsers, secret redaction, risk heuristics, API permission denial, exact-target enforcement, reviewer separation, revoked/expired authorization, revocation and remediation tracking.
- No source identity configuration or account changes are performed.

## Verification

See `R10_TEST_RESULTS.txt`. The full frontend production build and physical provider/Windows validation are not verified in this environment.
