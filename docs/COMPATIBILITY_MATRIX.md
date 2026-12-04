# Compatibility matrix

| Environment | Detection/test status | Release confidence |
|---|---|---|
| Debian 13 x86_64 | Actual build/test host | Locally exercised |
| Kali 2026.3 x86_64 | Mocked `/etc/os-release` and rolling-track fixtures; no real host | Not certified |
| Kali Rolling future updates | Runtime codename/source detection; tool versions discovered dynamically | Best-effort; future release smoke tests required |
| Debian-family x86_64 | Distribution-family detection and shared APT path | Locally exercised on Debian 13 |
| ARM64 | Architecture tier detection only | Not hardware-tested |
| Xfce/GNOME/KDE/LXQt/MATE/Cinnamon | Environment-variable detection logic | Unit-test coverage for KDE/headless; no desktop matrix |
| Wi-Fi/Bluetooth | `/sys` interface/controller inventory | No physical radio hardware available |

The Kali 2026.3 fixture confirms that `VERSION_ID=2026.3` is surfaced and `kali-rolling` is detected from codename or APT source metadata. It is a compatibility harness, not proof of an installation on Kali 2026.3.
