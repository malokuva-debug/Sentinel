# SENTINEL AI R17.29 DEV1

- Added deployment-managed CA bundle support to the concrete R17.28 HTTPX loopback transport. CA bundle path is validated at startup; TLS certificate chain and hostname/IP-SAN verification remain enabled.
- Added a real disposable loopback HTTPS acceptance test with an ephemeral CA and a server certificate bound to the loopback IP SAN.
- Added runtime registration acceptance using the callbacks returned by `get_lab_http_runtime()`, including the fail-closed unconfigured state.
- Updated the isolated-lab deployment documentation and checkpoint.
- No schema migration or assessment-profile change.
- Production remains NO-GO / NOT CERTIFIED.
