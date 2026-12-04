# R17 Upgrade and Recovery Guide

1. Record the installed version and verify there are no active scans, jobs or workflow runs.
2. Stop the launcher.
3. Copy the complete `data/` directory to protected backup storage. Include `sentinel.db`, `authorization-documents/`, `r15-evidence/`, `r13` evidence, captures, job artifacts, backups, and `reviewer.env` where present.
4. Verify the backup by hashing it and, where practical, test database integrity and application restore on a separate copy.
5. Stage the new source separately. Never unpack a source archive over the live `data/` directory.
6. Run the installer as the unprivileged application user. It applies schema migrations and preserves an existing reviewer secret.
7. Check `/api/system/health`, audit-chain integrity, project counts, evidence counts and login.
8. Keep the pre-upgrade backup until all records and evidence are verified.

Rollback: stop SENTINEL, preserve the failed-upgrade data directory for diagnosis, restore the complete pre-upgrade data backup, restore the matching source version, then start and verify. Do not mix an old schema database with new source code unless the migration/rollback path is explicitly supported.
