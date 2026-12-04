# R5 Reconnaissance & Asset Intelligence — Development 1

## Implemented
- New additive SQLite migration 5: assessment projects, project-to-global asset links, relationships, discovery snapshots and change ledger. Existing R3/R4 schema and data are retained.
- Project creation requires a currently approved, unexpired authorization document. This build deliberately requires exact scope equality with the reviewed document and does not implicitly authorize subdomains or expand CIDRs.
- Canonical asset types include domains/subdomains, IPv4/IPv6/CIDR, hosts, services, websites, APIs, certificates, cloud resources, containers, databases and network devices.
- Global deduplication is keyed by `(asset_type, identifier)`; project membership is a join table.
- Relationships must link two distinct assets already assigned to the same project.
- Inventory snapshots record new/removed/changed assets. JSON export includes project, inventory, graph edges and change history.
- Frontend Recon Workspace: create project, add/reuse assets, view inventory, create relationships, capture snapshots, review changes and export JSON.

## Safety and honest scope
- R5 Development 1 does **not** execute active reconnaissance. No DNS requests, CT queries, port scans, web crawls, subdomain enumeration or topology probes are performed by this release.
- Snapshot change detection compares inventory records and attributes supplied to the inventory. It is not a live observation feed.
- Graph is currently a searchable-data foundation/table view, not an interactive graph visualization.
- Project update/delete, operators/roles, scheduling, scan adapter integration and route/certificate collection are not implemented yet.
- Authorization is conservatively exact-scope; project scope cannot exceed the reviewed authorization host or CIDR in this version.

## API
- `GET/POST /api/r5/projects`
- `GET /api/r5/projects/{id}`
- `GET/POST /api/r5/projects/{id}/assets`
- `POST /api/r5/projects/{id}/relationships`
- `GET /api/r5/projects/{id}/graph`
- `POST /api/r5/projects/{id}/snapshots`
- `GET /api/r5/projects/{id}/changes`
- `GET /api/r5/projects/{id}/export`

## Validation
Run from project root: `python -m unittest discover -s tests -v` and `python -m compileall -q backend tests`.

R5 has not been tested on Kali or with real discovery tool binaries in this build environment.
