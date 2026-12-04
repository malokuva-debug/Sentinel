#!/usr/bin/env bash
# Installed by R17.9 to /usr/local/bin/sentinel-admin.
set -Eeuo pipefail
umask 077
BASE="${SENTINEL_BASE:-/opt/sentinel-ai}"
APP="${SENTINEL_APP_DIR:-$BASE/app}"
DATA="${SENTINEL_DATA_DIR:-/var/lib/sentinel-ai}"
CONFIG="${SENTINEL_CONFIG_DIR:-/etc/sentinel-ai}"
BACKUPS="${SENTINEL_BACKUP_DIR:-/var/backups/sentinel-ai}"
SERVICE=sentinel-api.service
HAS_SYSTEMD=0; if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then HAS_SYSTEMD=1; fi
SYSTEMD_DIR="${SENTINEL_SYSTEMD_DIR:-/etc/systemd/system}"
LOGROTATE_DIR="${SENTINEL_LOGROTATE_DIR:-/etc/logrotate.d}"
TMPFILES_DIR="${SENTINEL_TMPFILES_DIR:-/etc/tmpfiles.d}"
BIN_DIR="${SENTINEL_BIN_DIR:-/usr/local/bin}"
LIB_DIR="${SENTINEL_LIB_DIR:-/usr/local/lib/sentinel-ai}"
TEST_MODE="${SENTINEL_TEST_MODE:-0}"
mkdir -p "$BACKUPS"
log(){ printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
need_root(){ [[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }; }
sctl(){ if [[ "$TEST_MODE" != 1 && $HAS_SYSTEMD -eq 1 ]]; then systemctl "$@"; fi; }
service_is_active(){
  if [[ "$TEST_MODE" == 1 ]]; then return 1; fi
  if (( HAS_SYSTEMD )); then systemctl is-active --quiet "$SERVICE"
  elif [[ -f /run/sentinel-ai.pid ]]; then kill -0 "$(cat /run/sentinel-ai.pid)" 2>/dev/null; else return 1; fi
}
service_stop(){
  if [[ "$TEST_MODE" == 1 ]]; then return 0; fi
  if (( HAS_SYSTEMD )); then systemctl stop "$SERVICE" 2>/dev/null || true
  elif [[ -x /sbin/start-stop-daemon && -f /run/sentinel-ai.pid ]]; then /sbin/start-stop-daemon --stop --pidfile /run/sentinel-ai.pid --retry TERM/30/KILL/5 --remove-pidfile || true; rm -f /run/sentinel-ai.pid; fi
}
service_start(){
  if [[ "$TEST_MODE" == 1 ]]; then return 0; fi
  if (( HAS_SYSTEMD )); then systemctl start "$SERVICE" 2>/dev/null || true
  elif [[ -x /sbin/start-stop-daemon && -x /usr/local/bin/sentinel-api-run ]]; then /sbin/start-stop-daemon --start --background --make-pidfile --pidfile /run/sentinel-ai.pid --chuid sentinel --startas /usr/local/bin/sentinel-api-run || true; fi
}
fix_ownership(){ if [[ "$TEST_MODE" != 1 ]]; then chown "$@"; fi; }
new_backup(){
  local label="${1:-manual}" stamp tmp out
  stamp="$(date -u +%Y%m%dT%H%M%SZ)-$$"; tmp="$(mktemp -d)"; out="$BACKUPS/sentinel-${label}-${stamp}.tar.gz"
  mkdir -p "$tmp/data" "$tmp/config"
  [[ ! -d "$DATA" ]] || cp -a "$DATA/." "$tmp/data/"
  [[ ! -d "$CONFIG" ]] || cp -a "$CONFIG/." "$tmp/config/"
  printf 'created_utc=%s\nlabel=%s\n' "$stamp" "$label" > "$tmp/manifest.txt"
  tar -czf "$out" -C "$tmp" .; chmod 0600 "$out"; rm -rf "$tmp"
  log "Backup created: $out"; sha256sum "$out"; printf '%s\n' "$out"
}
validate_archive(){
  local archive="$1"
  tar -tzf "$archive" | awk '
    BEGIN{ok=1}
    {p=$0; sub(/^\.\//,"",p); if(p=="") next; if(p ~ /^\// || p ~ /(^|\/)\.\.($|\/)/ || !(p ~ /^(data|config|manifest.txt)(\/|$)/)) ok=0}
    END{exit !ok}' || { echo 'Backup archive contains an unsafe path or unexpected top-level entry.' >&2; return 1; }
}
case "${1:-status}" in
  status)
    echo 'SENTINEL service:'; if [[ "$TEST_MODE" == 1 ]]; then echo 'TEST MODE'; elif (( HAS_SYSTEMD )); then systemctl --no-pager --full status "$SERVICE" || true; else [[ -f /run/sentinel-ai.pid ]] && echo 'running (start-stop-daemon)' || echo 'stopped (start-stop-daemon)'; fi
    echo "Application: $APP"; echo "Data: $DATA"; echo "Configuration: $CONFIG"; echo "Backups: $BACKUPS"
    [[ -s "$CONFIG/sentinel.env" ]] && echo 'Configuration file: present' || echo 'Configuration file: MISSING'
    [[ -s "$DATA/sentinel.db" ]] && echo 'Database: present' || echo 'Database: not initialized'
    ;;
  doctor)
    python3 "$APP/packaging/deploy_doctor.py" --json
    ;;
  start)
    need_root; service_start
    if [[ "$TEST_MODE" != 1 ]]; then for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:8765/api/health >/dev/null 2>&1 && { log 'SENTINEL API is healthy.'; exit 0; }; sleep 1; done; echo 'Start requested but API health check failed; inspect journalctl or /var/log/sentinel-ai/api.log.' >&2; exit 1; fi
    ;;
  stop)
    need_root; service_stop; log 'SENTINEL stop requested.'
    ;;
  restart)
    need_root; service_stop; service_start
    if [[ "$TEST_MODE" != 1 ]]; then for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:8765/api/health >/dev/null 2>&1 && { log 'SENTINEL API restarted and is healthy.'; exit 0; }; sleep 1; done; echo 'Restart requested but API health check failed.' >&2; exit 1; fi
    ;;
  logs)
    need_root
    if [[ "$TEST_MODE" == 1 ]]; then echo 'TEST MODE: service logs not available.'
    elif (( HAS_SYSTEMD )); then journalctl -u "$SERVICE" -n 200 -f
    else tail -n 200 -f /var/log/sentinel-ai/api.log; fi
    ;;
  backup)
    need_root; restart_after=0; service_is_active && restart_after=1; service_stop
    trap 'if (( restart_after )); then service_start; fi' EXIT
    new_backup manual
    ;;
  restore)
    need_root
    archive="${2:-}"; confirm="${3:-}"
    [[ -n "$archive" && -f "$archive" ]] || { echo 'Usage: sudo sentinel-admin restore BACKUP.tar.gz --confirm-restore' >&2; exit 2; }
    [[ "$confirm" == --confirm-restore ]] || { echo 'Restore replaces the live data/configuration. Pass --confirm-restore explicitly.' >&2; exit 2; }
    validate_archive "$archive"
    restart_after=0; service_is_active && restart_after=1; service_stop
    trap 'if (( restart_after )); then service_start; fi' EXIT
    new_backup before-restore >/dev/null
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"; if (( restart_after )); then service_start; fi' EXIT
    python3 - "$archive" "$tmp" <<'PYEXTRACT'
import os,sys,tarfile
from pathlib import Path
archive,destination=sys.argv[1:]
root=Path(destination).resolve()
with tarfile.open(archive,'r:gz') as tf:
    members=tf.getmembers()
    for m in members:
        name=m.name.removeprefix('./')
        if name in ('', '.'): continue
        p=Path(name)
        if p.is_absolute() or '\\' in name or '..' in p.parts or p.parts[0] not in ('data','config','manifest.txt'):
            raise SystemExit(f'Unsafe backup path: {m.name!r}')
        if not (m.isdir() or m.isfile()):
            raise SystemExit(f'Unsupported link/device entry in backup: {m.name!r}')
        target=(root / p).resolve()
        try: target.relative_to(root)
        except ValueError: raise SystemExit(f'Backup path escapes destination: {m.name!r}')
    for m in members:
        name=m.name.removeprefix('./')
        if name in ('', '.'): continue
        target=root / name
        if m.isdir(): target.mkdir(parents=True,exist_ok=True); target.chmod(0o700)
        elif m.isfile():
            target.parent.mkdir(parents=True,exist_ok=True)
            source=tf.extractfile(m)
            fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
            with os.fdopen(fd,'wb') as out:
                while True:
                    block=source.read(1024*1024)
                    if not block: break
                    out.write(block)
PYEXTRACT
    [[ -d "$tmp/data" && -d "$tmp/config" && -s "$tmp/config/sentinel.env" ]] || { echo 'Backup is missing data/, config/ or sentinel.env.' >&2; exit 1; }
    for line in 'SENTINEL_DATA_DIR=/var/lib/sentinel-ai' 'SENTINEL_ALLOW_PRIVATE_TARGETS=0' 'SENTINEL_REMOTE_MODE=0' 'SENTINEL_REMOTE_ALLOWED_HOSTS='; do key=${line%%=*}; grep -q "^${key}=" "$tmp/config/sentinel.env" || printf '%s\n' "$line" >> "$tmp/config/sentinel.env"; done
    chmod 0640 "$tmp/config/sentinel.env"
    python3 "$APP/packaging/validate_config.py" "$tmp/config/sentinel.env" || { echo 'Backup configuration failed validation; live data has not been replaced.' >&2; exit 1; }
    mkdir -p "$DATA" "$CONFIG"
    # Replace only the two explicitly selected backup domains; application code remains untouched.
    find "$DATA" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    find "$CONFIG" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    cp -a "$tmp/data/." "$DATA/"; cp -a "$tmp/config/." "$CONFIG/"
    fix_ownership -R sentinel:sentinel "$DATA"; fix_ownership -R root:sentinel "$CONFIG"; chmod 0750 "$DATA" "$CONFIG"
    [[ ! -f "$CONFIG/sentinel.env" ]] || { fix_ownership root:sentinel "$CONFIG/sentinel.env"; chmod 0640 "$CONFIG/sentinel.env"; }
    if [[ -s "$DATA/sentinel.db" && -x "$BASE/venv/bin/python" ]]; then
      runuser -u sentinel -- "$BASE/venv/bin/python" - "$DATA/sentinel.db" <<'PY'
import sqlite3,sys
c=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro',uri=True)
assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
assert not c.execute('PRAGMA foreign_key_check').fetchall()
c.close()
PY
    fi
    log 'Restore applied and SQLite integrity checked (when a database was present).'
    ;;
  repair)
    need_root
    [[ -d "$APP/backend" && -x "$BASE/venv/bin/python" ]] || { echo 'Application or virtualenv missing. Re-run the release install.sh to repair deployment files.' >&2; exit 1; }
    [[ -s "$CONFIG/sentinel.env" ]] || { echo 'Production config missing; refusing to generate replacement credentials during repair. Re-run install.sh.' >&2; exit 1; }
    if [[ "$TEST_MODE" != 1 ]]; then getent group sentinel >/dev/null || groupadd --system sentinel; id sentinel >/dev/null 2>&1 || useradd --system --gid sentinel --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin sentinel; usermod --gid sentinel --groups sentinel --home "$DATA" --shell /usr/sbin/nologin sentinel; gpasswd -M sentinel sentinel; fi
    if [[ "$TEST_MODE" == 1 ]]; then mkdir -p "$DATA" "$CONFIG"
    else install -d -o sentinel -g sentinel -m 0750 "$DATA"; install -d -o root -g sentinel -m 0750 "$CONFIG"; fi
    fix_ownership root:sentinel "$CONFIG/sentinel.env"; chmod 0640 "$CONFIG/sentinel.env"
    python3 "$APP/packaging/validate_config.py" "$CONFIG/sentinel.env"
    fix_ownership -R sentinel:sentinel "$DATA"
    if [[ "$TEST_MODE" == 1 ]]; then
      env SENTINEL_DATA_DIR="$DATA" PYTHONPATH="$APP/backend" "$BASE/venv/bin/python" - <<'PY'
import asyncio
from app.db import init_db,integrity_check
async def main():
 await init_db(); r=await integrity_check()
 if not r.get('ok') or r.get('integrity')!='ok': raise SystemExit(f'Database integrity failed: {r}')
 print('Database migration/integrity: OK')
asyncio.run(main())
PY
    else
      runuser -u sentinel -- env SENTINEL_DATA_DIR="$DATA" PYTHONPATH="$APP/backend" "$BASE/venv/bin/python" - <<'PY'
import asyncio
from app.db import init_db,integrity_check
async def main():
 await init_db(); r=await integrity_check()
 if not r.get('ok') or r.get('integrity')!='ok': raise SystemExit(f'Database integrity failed: {r}')
 print('Database migration/integrity: OK')
asyncio.run(main())
PY
    fi
    if (( HAS_SYSTEMD )); then install -d -m 0755 "$SYSTEMD_DIR"; install -m 0644 "$APP/packaging/systemd/sentinel-api.service" "$SYSTEMD_DIR/sentinel-api.service"; sctl daemon-reload; sctl enable "$SERVICE"; sctl restart "$SERVICE"; else install -d -m 0755 "$BIN_DIR"; if [[ "$TEST_MODE" == 1 ]]; then install -m 0750 "$APP/packaging/sentinel-api-run" "$BIN_DIR/sentinel-api-run"; else install -o root -g sentinel -m 0750 "$APP/packaging/sentinel-api-run" "$BIN_DIR/sentinel-api-run"; fi; service_stop; service_start; fi
    if [[ "$TEST_MODE" != 1 ]]; then
      for _ in $(seq 1 30); do curl -fsS http://127.0.0.1:8765/api/health >/dev/null 2>&1 && break; sleep 1; done
      curl -fsS http://127.0.0.1:8765/api/health >/dev/null || { echo 'Repair did not restore API health; inspect journalctl -u sentinel-api.' >&2; exit 1; }
    fi
    log 'Repair completed without deleting project data.'
    ;;
  upgrade)
    need_root
    [[ -x "$APP/install.sh" ]] || { echo 'Installed source installer is missing; unpack the desired release and run sudo ./install.sh.' >&2; exit 1; }
    profile="$(cat "$CONFIG/install-profile" 2>/dev/null || echo standard)"
    case "$profile" in minimal|standard|full) ;; *) echo "Invalid stored install profile: $profile" >&2; exit 1;; esac
    exec "$APP/install.sh" --profile "$profile" --non-interactive
    ;;
  uninstall)
    need_root
    purge=0
    if [[ "${2:-}" == --purge-data && "${3:-}" == --confirm-delete-data ]]; then purge=1
    elif [[ $# -gt 1 ]]; then echo 'Usage: sudo sentinel-admin uninstall [--purge-data --confirm-delete-data]' >&2; exit 2; fi
    if (( purge )); then
      echo 'DESTRUCTIVE: projects, evidence, reports, audit records, authorization documents and secrets will be deleted after a backup.'
      if [[ "$TEST_MODE" != 1 ]]; then read -r -p 'Type DELETE SENTINEL DATA to continue: ' answer; [[ "$answer" == 'DELETE SENTINEL DATA' ]] || { echo 'Cancelled.'; exit 1; }; fi
      service_stop; new_backup pre-purge >/dev/null
    else
      log 'Non-destructive uninstall selected: persistent data/configuration/backups will be retained.'
      service_stop
    fi
    if (( HAS_SYSTEMD )); then
      sctl stop sentinel-privileged.service 2>/dev/null || true
      sctl disable sentinel-privileged.service 2>/dev/null || true
      sctl disable "$SERVICE" 2>/dev/null || true
    fi
    rm -f "$SYSTEMD_DIR/sentinel-api.service" "$SYSTEMD_DIR/sentinel-privileged.service" "$LOGROTATE_DIR/sentinel-ai" "$TMPFILES_DIR/sentinel-ai.conf" /run/sentinel-ai.pid
    rm -rf /usr/local/lib/sentinel-ai-privileged
    sctl daemon-reload
    rm -f "$BIN_DIR/sentinel-admin" "$BIN_DIR/sentinel" "$BIN_DIR/sentinel-api-run" "$LIB_DIR/sentinel-admin.sh"
    rmdir "$LIB_DIR" 2>/dev/null || true
    rm -rf "$APP" "$BASE/venv"
    if (( purge )); then rm -rf "$DATA" "$CONFIG"; fi
    log 'Application files and service removed.'
    if (( purge )); then log "Explicitly confirmed persistent data/configuration removal completed; protected backup remains in $BACKUPS."
    else log "Preserved all persistent data at $DATA, configuration at $CONFIG and backups at $BACKUPS."; fi
    ;;
  *) echo 'Usage: sentinel-admin {status|doctor|start|stop|restart|logs|backup|restore BACKUP.tar.gz --confirm-restore|repair|upgrade|uninstall [--purge-data --confirm-delete-data]}' >&2; exit 2;;
esac
