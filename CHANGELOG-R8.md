# R8 Changes

- Added additive SQLite migration 8 for services, infrastructure observations, database profiles and inventory import manifests.
- Added bounded TCP/TLS service inventory for an exact project-linked asset and curated port allowlist.
- Added service nodes and `exposes_service` / `hosts_database` relationships to the shared R5 asset graph.
- Added database inventory metadata for PostgreSQL, MySQL/MariaDB, MSSQL, MongoDB, Redis, Oracle and Elasticsearch; no credentials stored.
- Added partial local read-only Linux and fixed-script Windows host audit entry points.
- Added bounded secret-redacted import of operator-supplied Docker/Podman/Kubernetes/cloud/network inventory.
- Added explicitly unverified operator evidence for firewall, segmentation, routing, DNS, TLS, VPN, LDAP and SMB reviews.
- Added R8 frontend workspace and adapter availability catalog.
- Updated database backup restore validation to require schema 8.
