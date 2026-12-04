# R17.26 — Deployment-bound database and OCI connectors

## Scope

R17.26 adds deployment-facing connector primitives. It does not silently activate
cloud/database access: a trusted deployment must inject its secret-manager,
database-driver, DNS resolver and workload-identity callbacks. The existing
R17.2 reviewer approval and per-operation authorization checks remain the gate
for running assessment jobs.

## PostgreSQL

`collect_postgres_metadata_rotating(...)` resolves an opaque
`vault://`, `aws-secretsmanager://`, `azure-keyvault://` or
`gcp-secretmanager://` reference for each operation. It requires exact approved
host/database binding and `sslmode=verify-full`, and passes the expected server
hostname to the driver factory. The callback must use a driver that honors
PostgreSQL `verify-full` semantics. Only fixed metadata queries are run; no row
contents are read. Secret-like values in the resolver result are nulled in a
`finally` block. A deployment should return a fresh secret object per call.

## MySQL

`collect_mysql_metadata_rotating(...)` similarly resolves per operation and
requires exact host/database, a configured CA reference, and driver flags
`ssl_verify_cert=True` and `ssl_verify_identity=True`. The connector executes a
read-only transaction and fixed `information_schema` metadata queries. The
server-reported hostname, database and TLS cipher are checked before metadata
is returned. No application rows are selected.

The deployment must protect CA material and ensure the selected driver version
actually enforces both verification flags. Fake-driver tests verify argument
binding; they do not establish the correctness of an arbitrary deployment's
driver or CA configuration.

## OCI registry retrieval

`fetch_allowlisted_oci_manifest_pinned(...)` requires all of:

- Exact `registry/repository@sha256:...` immutable reference.
- Registry hostname in the explicit hostname allowlist.
- Explicit egress CIDRs; every DNS answer must fall inside the configured set.
- Exactly one resolved IP address for this strict first implementation.
- HTTPS with a default trust store, TLS SNI and certificate hostname validation
  for the registry hostname, while the TCP connection is pinned to the
  validated IP. The request does not use ambient proxy configuration.
- Optional deployment workload-identity callback returning an access token
  and Unix expiry. Tokens expiring within 30 seconds are rejected and never
  included in results.

Only a bounded manifest GET is performed. Redirects are not followed, the
manifest digest is verified, and no image layers are fetched or executed. The
allowlisted egress CIDRs are a deployment policy input and must be narrow; do
not use `0.0.0.0/0` or `::/0` as an allowlist.

## Validation and limitations

The new tests use fake secret managers, fake database drivers, controlled DNS
answers and a mocked manifest fetcher. No live cloud account, database, DNS
provider, registry or workload-identity service was contacted. Deployment
acceptance still requires isolated live tests using least-privilege accounts,
rotated credentials, real CA/hostname verification, constrained egress and
registry workload identity. Native Azure/GCP effective-permission collection,
authenticated two-user lab HTTP execution, and SQLi/SSRF disposable-clone
validators remain future work. Production remains NO-GO pending those tests,
full regression, Windows/frontend acceptance and independent security review.
