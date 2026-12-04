# R17 Installation Guide (Release Candidate)

## Supported installer target

The installer is intended for Kali/Debian Linux on x86_64 or aarch64. Only Debian 13 x86_64 was available for source-level checks; neither Kali nor ARM64 has been physically validated. Internet access to configured APT and npm/PyPI repositories is required. Offline installation is not implemented.

## Install

1. Extract the source archive to a user-owned directory.
2. Ensure at least 3 GiB free disk space.
3. Run as the normal desktop user, not root:

   ```bash
   chmod +x install.sh sentinel
   ./install.sh
   ```

4. The installer installs distro prerequisites using APT, creates `backend/.venv`, installs Python requirements, installs frontend dependencies, builds the UI, creates a reviewer secret if missing, and initializes/upgrades the SQLite database.
5. The reviewer secret is stored in `data/reviewer.env` with mode 0600. Preserve it securely; do not commit it or send it in chat.
6. Launch with `./sentinel`. The application is local-only at `http://127.0.0.1:5173`.

## Existing installation / upgrade

- Stop SENTINEL before replacing source files.
- Back up the entire `data/` directory, including the SQLite database, authorization documents, evidence, backups and `reviewer.env`.
- Extract the new source over a separate staging directory first; compare local configuration and custom changes.
- Preserve the existing `data/` directory. Do not replace it with the source archive's placeholder.
- Run `./install.sh`; it preserves an existing reviewer secret and applies additive database migrations.
- Start `./sentinel` and verify `./sentinel status` and `/api/system/health`.
- If migration fails, stop and restore the pre-upgrade data backup. Do not delete the original backup until verification is complete.

## Repair

There is no dedicated repair subcommand yet. Re-running `./install.sh` recreates the Python virtual environment and frontend dependencies and calls the database migration initializer. It does not delete project evidence. Keep a full data backup before repair.

## Uninstall

A fully automated uninstall is not provided in this release candidate. Stop the launcher with Ctrl+C or `./sentinel stop`, preserve the complete `data/` directory and logs, and remove application source only after verifying the backup. The installer does not silently delete evidence or runtime data.
