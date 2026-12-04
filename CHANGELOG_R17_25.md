# R17.25 DEV1

- Added Azure RBAC snapshot evaluator with supplied ancestor-scope inheritance, data actions, not-actions, deny precedence/exclusions, and conservative PIM/condition handling.
- Added GCP organization/folder/project policy-chain evaluator with supplied group membership, custom roles, deny precedence/exceptions, and conditional-binding uncertainty.
- Registered unified-execution adapters for exact-asset Azure/GCP snapshot evaluation and two-principal isolated-lab canary matrices.
- Added ephemeral secret-reference PostgreSQL connector primitive and fixed read-only MySQL metadata connector primitive.
- Added allowlisted HTTPS OCI manifest retrieval by immutable digest with redirect blocking, byte cap, and ephemeral bearer-token callback.
- Added two-principal/two-canary authorization matrix evidence verification.
- Advanced autonomous assessment acceptance profile to v9; prior v8 acceptances are invalidated.
- No database schema migration; schema remains 23.
