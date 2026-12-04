# SENTINEL AI R10 DEV1

R10 introduces the Identity & Directory Security workspace, schema-10 identity graph and findings/remediation model, approved directory/cloud export import, and fixed read-only Entra/AWS/GCP/Windows CLI integrations when their tools are present.

All live queries require an active approved project, exact linked asset, independently reviewer-granted provider operation, named operator and exact confirmation. Entra tenant, AWS account and GCP project identity are checked against the approved asset before query execution. Windows inventory is limited to the exact local host. The existing R3–R9 functions and records are retained.

Identity risk is evidence-based and conservative. The graph is not a provider effective-access calculation. AD GPO policy settings, ADCS template collection and Kerberos configuration collection and several cloud identity areas remain outstanding; see `docs/R10_IDENTITY_DIRECTORY_SECURITY.md`.

No identity writes, credential theft, password spraying, ticket manipulation or account takeover functionality is included.
