# SENTINEL Upgrade Guide — R17.10 Audit Checkpoint

R17.10 is an audit checkpoint based on R17.9, not a deployable upgrade release. No R17.9-to-R17.10 database or application upgrade is defined because this checkpoint does not change runtime application features or schema.

For evaluating the retained R17.9 lifecycle code:
1. Clone a disposable copy of the existing host/data volume.
2. Verify a backup and perform a restore rehearsal before upgrade.
3. Keep the existing configuration and persistent data separate from the application directory.
4. Run the R17.9 admin upgrade operation only on the disposable clone.
5. Validate schema, integrity, service account ownership, API health and the frontend bundle.
6. Retain rollback snapshot until acceptance.

An actual R17.8-to-R17.9 service upgrade was not run. Do not infer upgrade safety from isolated dispatcher tests.
