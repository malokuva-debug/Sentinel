# R17 Troubleshooting

- **Installer says root is not allowed:** run `./install.sh` as your normal user; it requests sudo for APT only.
- **Insufficient disk:** free at least 3 GiB on the filesystem containing the project and retry.
- **Node.js too old:** use a trusted Kali/Debian package source providing Node.js 20 or newer.
- **npm registry DNS failure:** check DNS, proxy and registry access. Offline frontend dependency installation is not supported. No remote install script is executed by the installer.
- **Python dependency failure:** inspect `install.log`; verify APT/PyPI access and Python 3 venv support.
- **Frontend build failure:** inspect npm output and `frontend` dependencies. A successful TSX syntax parse is not the same as a Vite production build.
- **Database migration failure:** stop the app, preserve the full `data/` directory, inspect logs and restore a pre-upgrade backup if needed.
- **Reviewer approval disabled:** verify `data/reviewer.env` contains `SENTINEL_REVIEWER_KEY` and is mode 0600; restart the launcher.
- **API says loopback-only:** use the local browser URL; LAN and remote access are intentionally unsupported.
- **Ollama unavailable:** install and start Ollama separately; verify `http://127.0.0.1:11434/api/version`. AI features remain unavailable without it.
- **Tool unavailable:** use Tool Manager/health diagnostics to inspect PATH and version. Adapter presence does not imply the executable is installed.
- **Do not delete data:** database, authorization documents, evidence and backups are user records. This release has no automated evidence-deleting uninstall.
