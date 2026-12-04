# SENTINEL R17.10 Compatibility Matrix

Only rows with an actual host/VM execution are marked tested. Build-time source compatibility is not runtime support certification.

| Target | Architecture | Actual environment evidence | Status |
|---|---|---|---|
| Debian GNU/Linux 13 (trixie) | amd64 | Host preflight, Python/backend tests, shell checks, systemd unit parser checks | **Partially tested**; no clean installation/service deployment |
| Debian 12 | amd64 | No host/VM available | Not tested |
| Kali Rolling | amd64 | No host/VM available | Not tested |
| Debian | ARM64 | No host/VM available | Not tested |
| Kali Rolling | ARM64 | No host/VM available | Not tested |

## Observed tool versions (Debian 13 amd64)

- Kernel 6.18.57; Python 3.13.5; pip 25.1.1.
- Node.js 22.16.0; npm 10.9.2; global TypeScript 5.8.3.
- Chromium 144.0.7559.96; systemd 257.9; GCC 14.2.0.
- `bwrap` absent; Vite not installed globally; frontend npm dependencies unavailable.

**Support statement:** No Kali or ARM64 support claim is made. Debian 13 amd64 has partial developer-environment verification only, not a certified installation.
