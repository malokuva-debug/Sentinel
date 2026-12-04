# R17.26 DEV1

- Added per-operation secret-manager resolution for PostgreSQL and MySQL.
- PostgreSQL requires `verify-full` and explicit expected server hostname binding.
- MySQL requires CA material plus certificate and hostname verification flags; retains read-only metadata-only behavior.
- Added OCI manifest retrieval with explicit egress CIDR enforcement, DNS answer pinning, HTTPS hostname verification, no ambient proxy and optional short-lived workload-identity token callback.
- Added tests for secret clearing, host/database binding, TLS verification flags, DNS rebinding/mixed-answer rejection, token expiry, pinned destination and immutable digest validation.
- No schema migration and no change to existing approval gates.
