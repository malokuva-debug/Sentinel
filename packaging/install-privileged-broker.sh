#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo: sudo ./packaging/install-privileged-broker.sh'; exit 1; fi
[[ "$ROOT" == /opt/sentinel-ai/app ]] || { echo "Install SENTINEL at /opt/sentinel-ai/app first (current: $ROOT)."; exit 1; }
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || { echo 'The restricted broker requires an active systemd host.'; exit 1; }
getent group sentinel >/dev/null || groupadd --system sentinel
id sentinel >/dev/null 2>&1 || useradd --system --gid sentinel --home-dir /var/lib/sentinel-ai --no-create-home --shell /usr/sbin/nologin sentinel
install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel-ai
install -d -o root -g root -m 0755 /usr/local/lib/sentinel-ai-privileged
install -o root -g root -m 0644 "$ROOT/backend/app/privileged_broker.py" /usr/local/lib/sentinel-ai-privileged/privileged_broker.py
install -m 0644 "$ROOT/packaging/systemd/sentinel-privileged.service" /etc/systemd/system/sentinel-privileged.service
systemd-analyze verify /etc/systemd/system/sentinel-privileged.service
systemctl daemon-reload
systemctl enable --now sentinel-privileged.service
printf '\nRestricted SENTINEL package broker installed.\n'
printf 'Only the dedicated sentinel service group can access its 0660 Unix socket.\n'
printf 'Broker log: journalctl -u sentinel-privileged.service -f\n'
