#!/usr/bin/env bash
# SENTINEL R17.9 installer. Run: sudo ./install.sh [--profile minimal|standard|full] [--offline DIR] [--non-interactive]
set -Eeuo pipefail
umask 077
SOURCE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE=""; OFFLINE=""; NONINTERACTIVE=0; ENABLE_BROKER=0
while (($#)); do
  case "$1" in
    --profile) PROFILE="${2:?profile required}"; shift 2;;
    --offline) OFFLINE="${2:?offline directory required}"; shift 2;;
    --non-interactive) NONINTERACTIVE=1; shift;;
    --enable-privileged-broker) ENABLE_BROKER=1; shift;;
    -h|--help) echo 'Usage: sudo ./install.sh [--profile minimal|standard|full] [--offline DIR] [--non-interactive] [--enable-privileged-broker]'; exit 0;;
    *) echo "Unknown argument: $1" >&2; exit 2;;
  esac
done
if [[ $EUID -ne 0 ]]; then command -v sudo >/dev/null || { echo "sudo is required; run as root or install sudo first." >&2; exit 1; }; exec sudo --preserve-env=PATH "$0" "$@"; fi
[[ -d "$SOURCE_ROOT/backend/app" && -f "$SOURCE_ROOT/backend/requirements.txt" ]] || { echo "[FAIL] Not a SENTINEL source directory: $SOURCE_ROOT" >&2; exit 1; }
if [[ -z "$PROFILE" ]]; then
  if (( NONINTERACTIVE )); then PROFILE=standard
  else
    echo 'SENTINEL R17.9 installation profile'
    echo '  1) Minimal  - core platform, Python runtime, production web UI'
    echo '  2) Standard - Minimal + common discovery utilities'
    echo '  3) Full     - Standard + additional network diagnostics'
    read -r -p 'Select [1-3] (default 2): ' choice
    case "${choice:-2}" in 1) PROFILE=minimal;; 2) PROFILE=standard;; 3) PROFILE=full;; *) echo 'Invalid profile.'; exit 2;; esac
  fi
fi
case "$PROFILE" in minimal|standard|full) ;; *) echo "Invalid profile: $PROFILE" >&2; exit 2;; esac
if [[ -n "$OFFLINE" ]]; then OFFLINE="$(realpath "$OFFLINE")"; [[ -d "$OFFLINE" ]] || { echo "Offline directory not found: $OFFLINE"; exit 1; }; fi

APP_BASE=/opt/sentinel-ai
APP_DIR="$APP_BASE/app"
STAGE="$APP_BASE/.staging-$$"
DATA_DIR=/var/lib/sentinel-ai
CONFIG_DIR=/etc/sentinel-ai
LOG_DIR=/var/log/sentinel-ai
BACKUP_DIR=/var/backups/sentinel-ai
SERVICE=sentinel-api.service
HAS_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then HAS_SYSTEMD=1; fi
INSTALL_LOG="/var/log/sentinel-ai/install-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
mkdir -p "$LOG_DIR" "$APP_BASE"
# Recover the last known-good application if a previous process was killed between directory swaps.
if [[ ! -d "$APP_DIR" ]]; then RECOVERY="$(find "$APP_BASE" -maxdepth 1 -type d -name 'app.rollback-*' -print | sort | tail -n 1)"; if [[ -n "$RECOVERY" ]]; then mv "$RECOVERY" "$APP_DIR"; echo "Recovered interrupted deployment from $RECOVERY"; fi; fi
chmod 0750 "$LOG_DIR"
exec > >(tee -a "$INSTALL_LOG") 2>&1
STEP=0; TOTAL=10; CURRENT_STEP='initialization'; OLD_APP=''; ROLLBACK_TMP=''; FRONTEND_BUILD_TMP=''; SERVICE_WAS_ACTIVE=0
log(){ printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
progress(){ local p=$1; printf '[PROGRESS] %3d%%\n' "$p"; }
step(){ STEP=$((STEP+1)); CURRENT_STEP="$1"; log "STEP $STEP/$TOTAL: $CURRENT_STEP"; progress $(((STEP-1)*100/TOTAL)); }
done_step(){ progress $((STEP*100/TOTAL)); log "STEP $STEP completed"; }
fail(){ local rc=$?; log "FAIL at step $STEP ($CURRENT_STEP), exit=$rc: $*"; log "Recovery: inspect $INSTALL_LOG; application data is retained at $DATA_DIR and config at $CONFIG_DIR. Re-run ./install.sh after correcting the reported dependency or permission."; if [[ -n "$OLD_APP" && -d "$OLD_APP" ]]; then rm -rf "$APP_DIR"; mv "$OLD_APP" "$APP_DIR"; fi; if (( SERVICE_WAS_ACTIVE )); then if (( HAS_SYSTEMD )); then systemctl restart "$SERVICE" || true; else /sbin/start-stop-daemon --stop --pidfile /run/sentinel-ai.pid --retry TERM/30/KILL/5 --remove-pidfile || true; rm -f /run/sentinel-ai.pid; /sbin/start-stop-daemon --start --background --make-pidfile --pidfile /run/sentinel-ai.pid --chuid sentinel --startas /usr/local/bin/sentinel-api-run || true; fi; fi; rm -rf "$STAGE"; [[ -z "$ROLLBACK_TMP" ]] || rm -rf "$ROLLBACK_TMP"; [[ -z "$FRONTEND_BUILD_TMP" ]] || rm -rf "$FRONTEND_BUILD_TMP"; exit "$rc"; }
trap 'rc=$?; if ((rc!=0)); then fail "command failed (line ${BASH_LINENO[0]:-unknown})"; fi' ERR
trap 'fail "installation interrupted by signal"' INT TERM

step 'Detecting distribution, release, kernel, architecture and resources'
[[ -r /etc/os-release ]] || fail '/etc/os-release is unavailable.'
. /etc/os-release
ID_LIKE=" ${ID_LIKE:-} "
case " ${ID:-} ${ID_LIKE} " in *' kali '*|*' debian '*) ;; *) fail "Unsupported distribution family: ${PRETTY_NAME:-unknown}; Kali/Debian family required.";; esac
ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "$ARCH" in amd64|x86_64) ARCH=amd64;; arm64|aarch64) ARCH=arm64;; *) fail "Unsupported architecture: $ARCH (amd64/arm64 only).";; esac
FREE_KB="$(df -Pk "$SOURCE_ROOT" | awk 'NR==2 {print $4}')"
RAM_KB="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
CPU_COUNT="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
log "Distribution=${PRETTY_NAME:-$ID} ID=$ID VERSION=${VERSION_ID:-unknown} kernel=$(uname -r) architecture=$ARCH CPU=$CPU_COUNT RAM_MB=$((RAM_KB/1024)) free_disk_MB=$((FREE_KB/1024))"
(( FREE_KB >= 2097152 )) || fail 'At least 2 GiB free disk is required.'
(( RAM_KB >= 1572864 )) || log 'WARNING: less than 1.5 GiB RAM detected; runtime concurrency should remain low.'
done_step

step 'Verifying or installing operating-system dependencies'
BASE_PKGS=(python3 python3-venv python3-pip python3-dev build-essential libffi-dev libssl-dev ca-certificates curl passwd logrotate)
BUILD_FRONTEND=1
if [[ -s "$SOURCE_ROOT/frontend/dist/index.html" || ( -n "$OFFLINE" && -f "$OFFLINE/frontend-dist.tar.gz" ) ]]; then BUILD_FRONTEND=0; fi
if (( BUILD_FRONTEND )) && [[ ! -f "$SOURCE_ROOT/frontend/package-lock.json" ]]; then echo '[FAIL] frontend/package-lock.json is missing. Refusing an unpinned npm install; generate and review the lockfile, then use npm ci.' >&2; exit 1; fi
case "$PROFILE" in
 standard) EXTRA_PKGS=(git jq nmap dnsutils whois);;
 full) EXTRA_PKGS=(git jq nmap dnsutils whois traceroute netcat-openbsd tcpdump);;
 minimal) EXTRA_PKGS=();;
esac
if (( BUILD_FRONTEND )); then EXTRA_PKGS+=(nodejs npm); fi
if [[ -n "$OFFLINE" && -d "$OFFLINE/debs" ]] && compgen -G "$OFFLINE/debs/*.deb" >/dev/null; then
  apt-get install -y --no-download "$OFFLINE"/debs/*.deb || fail 'Offline .deb set is incomplete or incompatible. Add all transitive Debian packages for this exact release and architecture.'
  apt-get install -y --no-download "${BASE_PKGS[@]}" "${EXTRA_PKGS[@]}" || fail 'Offline system package cache is incomplete for the selected profile.'
else
  if [[ -z "$OFFLINE" ]]; then apt-get update || fail 'APT metadata update failed; use a complete --offline package bundle if this host has no network.'; fi
  apt-get install -y ${OFFLINE:+--no-download} "${BASE_PKGS[@]}" "${EXTRA_PKGS[@]}" || fail 'Required OS packages are missing. Install them from trusted Debian/Kali repositories or provide offline/debs.'
fi
command -v python3 >/dev/null || fail 'python3 missing after package step.'
PY_MINOR="$(python3 -c 'import sys; print(sys.version_info.major*100+sys.version_info.minor)')"
(( PY_MINOR >= 311 )) || fail 'Python 3.11 or newer is required.'
if (( BUILD_FRONTEND )); then command -v node >/dev/null || fail 'Node.js is required to build the production frontend (or provide prebuilt frontend/dist).'; NODE_MAJOR="$(node -p 'Number(process.versions.node.split(".")[0])')"; (( NODE_MAJOR >= 18 )) || fail "Node.js 18+ required; found $(node --version)."; fi
DOCTOR_ARGS=(--root "$SOURCE_ROOT" --json); if (( BUILD_FRONTEND )); then DOCTOR_ARGS+=(--require-frontend-build); fi
python3 "$SOURCE_ROOT/packaging/deploy_doctor.py" "${DOCTOR_ARGS[@]}" || fail 'Read-only deployment preflight found missing or unsupported dependencies; review the JSON report above.'
done_step

step 'Building or validating production frontend assets'
if [[ -n "$OFFLINE" && -f "$OFFLINE/frontend-dist.tar.gz" ]]; then
  rm -rf "$SOURCE_ROOT/frontend/dist"; mkdir -p "$SOURCE_ROOT/frontend/dist"
  tar -tzf "$OFFLINE/frontend-dist.tar.gz" | grep -q '^\(\./\)\?index.html$' || fail 'Offline frontend bundle must contain index.html at its root.'
  tar -xzf "$OFFLINE/frontend-dist.tar.gz" -C "$SOURCE_ROOT/frontend/dist"
elif [[ ! -f "$SOURCE_ROOT/frontend/dist/index.html" ]]; then
  getent passwd nobody >/dev/null || fail 'Unprivileged build account nobody is missing; cannot safely run npm lifecycle scripts as root.'
  if [[ -n "$OFFLINE" ]]; then [[ -d "$OFFLINE/npm-cache" ]] || fail 'Offline frontend build requires offline/npm-cache or offline/frontend-dist.tar.gz.'; fi
  FRONTEND_BUILD_TMP="$(mktemp -d /var/tmp/sentinel-frontend-build.XXXXXX)"
  mkdir -p "$FRONTEND_BUILD_TMP/src" "$FRONTEND_BUILD_TMP/home" "$FRONTEND_BUILD_TMP/tmp" "$FRONTEND_BUILD_TMP/npm-cache"
  tar -C "$SOURCE_ROOT/frontend" --exclude=./node_modules --exclude=./dist --exclude=./.git -cf - . | tar -C "$FRONTEND_BUILD_TMP/src" -xf -
  if [[ -n "$OFFLINE" ]]; then cp -a "$OFFLINE/npm-cache/." "$FRONTEND_BUILD_TMP/npm-cache/"; fi
  chown -R nobody:"$(id -gn nobody)" "$FRONTEND_BUILD_TMP"
  if [[ -n "$OFFLINE" ]]; then
    (cd "$FRONTEND_BUILD_TMP/src" && runuser -u nobody -- env HOME="$FRONTEND_BUILD_TMP/home" TMPDIR="$FRONTEND_BUILD_TMP/tmp" npm ci --offline --cache "$FRONTEND_BUILD_TMP/npm-cache" --no-audit --no-fund) || fail 'Offline npm ci failed; cache must contain every package in the reviewed lockfile.'
  else
    (cd "$FRONTEND_BUILD_TMP/src" && runuser -u nobody -- env HOME="$FRONTEND_BUILD_TMP/home" TMPDIR="$FRONTEND_BUILD_TMP/tmp" npm ci --no-audit --no-fund) || fail 'npm ci failed; check registry access and the reviewed package-lock.json.'
  fi
  (cd "$FRONTEND_BUILD_TMP/src" && runuser -u nobody -- env HOME="$FRONTEND_BUILD_TMP/home" TMPDIR="$FRONTEND_BUILD_TMP/tmp" npm run build) || fail 'Frontend TypeScript/Vite production build failed. See the exact npm error above.'
  rm -rf "$SOURCE_ROOT/frontend/dist"; cp -a "$FRONTEND_BUILD_TMP/src/dist" "$SOURCE_ROOT/frontend/dist"; chown -R root:root "$SOURCE_ROOT/frontend/dist"
  rm -rf "$FRONTEND_BUILD_TMP"; FRONTEND_BUILD_TMP=''
fi
[[ -s "$SOURCE_ROOT/frontend/dist/index.html" ]] || fail 'Production frontend index.html is missing or empty.'
done_step

step 'Creating dedicated service identity and protected directories'
getent group sentinel >/dev/null || groupadd --system sentinel
id sentinel >/dev/null 2>&1 || useradd --system --gid sentinel --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin sentinel
usermod --gid sentinel --groups sentinel --home "$DATA_DIR" --shell /usr/sbin/nologin sentinel
gpasswd -M sentinel sentinel
install -d -o root -g root -m 0755 "$APP_BASE"
install -d -o sentinel -g sentinel -m 0750 "$DATA_DIR" "$LOG_DIR"
install -d -o root -g sentinel -m 0750 "$CONFIG_DIR"
install -d -o root -g root -m 0750 "$BACKUP_DIR"
done_step

step 'Backing up existing installation and deploying application source'
if (( HAS_SYSTEMD )) && systemctl is-active --quiet "$SERVICE" 2>/dev/null; then SERVICE_WAS_ACTIVE=1; systemctl stop "$SERVICE"; elif (( ! HAS_SYSTEMD )) && [[ -f /run/sentinel-ai.pid ]]; then SERVICE_WAS_ACTIVE=1; /sbin/start-stop-daemon --stop --pidfile /run/sentinel-ai.pid --retry TERM/30/KILL/5 --remove-pidfile || true; rm -f /run/sentinel-ai.pid; fi
mkdir -p "$APP_BASE/releases"
if [[ -d "$APP_DIR" ]]; then
  ROLLBACK_TMP="$APP_BASE/.rollback-staging-$$"
  OLD_APP="$APP_BASE/app.rollback-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  cp -a "$APP_DIR" "$ROLLBACK_TMP"
  mv "$ROLLBACK_TMP" "$OLD_APP"
  ROLLBACK_TMP=''
  if [[ -d "$DATA_DIR" && -n "$(find "$DATA_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    PRE_TMP="$(mktemp -d)"; mkdir -p "$PRE_TMP/data" "$PRE_TMP/config"
    cp -a "$DATA_DIR/." "$PRE_TMP/data/"; cp -a "$CONFIG_DIR/." "$PRE_TMP/config/" 2>/dev/null || true
    printf 'created_utc=%s\nlabel=pre-upgrade\n' "$(date -u +%FT%TZ)" > "$PRE_TMP/manifest.txt"
    tar -czf "$BACKUP_DIR/pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz" -C "$PRE_TMP" .
    rm -rf "$PRE_TMP"; chmod 0600 "$BACKUP_DIR"/pre-upgrade-*.tar.gz
  fi
fi
rm -rf "$STAGE"; install -d -m 0755 "$STAGE"
# Source-only deployment: runtime state and developer dependencies never enter /opt.
tar -C "$SOURCE_ROOT" --exclude='./.git' --exclude='./data' --exclude='./logs' --exclude='./install.log' --exclude='./backend/.venv' --exclude='./frontend/node_modules' --exclude='./__pycache__' --exclude='*.pyc' -cf - . | tar -C "$STAGE" -xf -
[[ -s "$STAGE/frontend/dist/index.html" ]] || fail 'Staged production UI missing.'
rm -rf "$APP_DIR"; mv "$STAGE" "$APP_DIR"; chown -R root:sentinel "$APP_DIR"; chmod -R u=rwX,g=rX,o= "$APP_DIR"
# Keep executable launch scripts executable for administrator use only.
chmod 0750 "$APP_DIR/install.sh" "$APP_DIR/sentinel" 2>/dev/null || true
done_step

step 'Installing pinned Python dependencies into service virtualenv'
if [[ -n "$OFFLINE" ]]; then
  [[ -d "$OFFLINE/wheels" ]] || fail 'Offline Python install requires offline/wheels containing every pinned wheel.'
  python3 -m venv "$APP_BASE/venv"
  "$APP_BASE/venv/bin/python" -m pip install --no-index --find-links "$OFFLINE/wheels" -r "$APP_DIR/backend/requirements.txt" || fail 'Offline Python wheelhouse is incomplete or incompatible.'
else
  python3 -m venv "$APP_BASE/venv"
  "$APP_BASE/venv/bin/python" -m pip install --upgrade pip || fail 'pip bootstrap failed.'
  "$APP_BASE/venv/bin/python" -m pip install -r "$APP_DIR/backend/requirements.txt" || fail 'Python dependency installation failed.'
fi
chown -R root:sentinel "$APP_BASE/venv"; chmod -R g+rX,o= "$APP_BASE/venv"
done_step

step 'Initializing secrets and private production configuration'
ENV_FILE="$CONFIG_DIR/sentinel.env"
touch "$ENV_FILE"; chmod 0640 "$ENV_FILE"; chown root:sentinel "$ENV_FILE"
ensure_secret(){ local key="$1"; local bytes="$2"; if ! grep -qE "^${key}=.{32,}$" "$ENV_FILE"; then local value; value="$(python3 -c "import secrets; print(secrets.token_urlsafe($bytes))")"; if grep -q "^${key}=" "$ENV_FILE"; then sed -i "/^${key}=/d" "$ENV_FILE"; fi; printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"; log "Generated secret: $key"; fi; }
ensure_secret SENTINEL_REVIEWER_KEY 48
ensure_secret SENTINEL_WEBHOOK_MASTER_KEY 48
ensure_secret SENTINEL_CI_WEBHOOK_KEY 48
ensure_secret SENTINEL_WORKER_PROXY_SECRET 48
for line in 'SENTINEL_DATA_DIR=/var/lib/sentinel-ai' 'OLLAMA_URL=http://127.0.0.1:11434' 'SENTINEL_ALLOW_PRIVATE_TARGETS=0' 'SENTINEL_REMOTE_MODE=0' 'SENTINEL_REMOTE_ALLOWED_HOSTS='; do key=${line%%=*}; grep -q "^${key}=" "$ENV_FILE" || printf '%s\n' "$line" >> "$ENV_FILE"; done
chmod 0640 "$ENV_FILE"; chown root:sentinel "$ENV_FILE"
chown -R sentinel:sentinel "$DATA_DIR" "$LOG_DIR"; chmod 0750 "$DATA_DIR" "$LOG_DIR"
# Validate secrets, exact remote host allowlist and shell-safe private config without printing values.
python3 "$SOURCE_ROOT/packaging/validate_config.py" "$ENV_FILE" || fail 'Production configuration validation failed.'
done_step

step 'Migrating database as the non-root service account'
runuser -u sentinel -- env SENTINEL_DATA_DIR="$DATA_DIR" PYTHONPATH="$APP_DIR/backend" "$APP_BASE/venv/bin/python" -c 'import asyncio; from app.db import init_db, integrity_check; asyncio.run(init_db()); r=asyncio.run(integrity_check()); assert r.get("ok") and r.get("integrity")=="ok",r; print("SQLite schema migration and integrity check passed.")' || fail 'Database initialization/integrity validation failed; existing data was not deleted.'
done_step

step 'Installing hardened systemd service and lifecycle commands'
install -d -m 0755 /usr/local/lib/sentinel-ai /usr/local/bin
install -m 0750 "$APP_DIR/packaging/sentinel-admin.sh" /usr/local/lib/sentinel-ai/sentinel-admin.sh
install -o root -g sentinel -m 0750 "$APP_DIR/packaging/sentinel-api-run" /usr/local/bin/sentinel-api-run
ln -sfn /usr/local/lib/sentinel-ai/sentinel-admin.sh /usr/local/bin/sentinel-admin
ln -sfn "$APP_DIR/sentinel" /usr/local/bin/sentinel
if [[ -f "$APP_DIR/packaging/logrotate/sentinel-ai" ]]; then install -m 0644 "$APP_DIR/packaging/logrotate/sentinel-ai" /etc/logrotate.d/sentinel-ai; fi
if [[ -f "$APP_DIR/packaging/tmpfiles/sentinel-ai.conf" ]]; then install -m 0644 "$APP_DIR/packaging/tmpfiles/sentinel-ai.conf" /etc/tmpfiles.d/sentinel-ai.conf; fi
if (( ENABLE_BROKER )); then (( HAS_SYSTEMD )) || fail 'The restricted privileged broker requires active systemd; it is never installed on non-systemd hosts.'; "$APP_DIR/packaging/install-privileged-broker.sh"; fi
if (( HAS_SYSTEMD )); then
  install -m 0644 "$APP_DIR/packaging/systemd/sentinel-api.service" /etc/systemd/system/sentinel-api.service
  systemd-analyze verify /etc/systemd/system/sentinel-api.service || fail 'systemd unit validation failed.'
  systemctl daemon-reload; systemctl enable sentinel-api.service
  systemctl restart sentinel-api.service || fail 'systemd failed to start SENTINEL. Check journalctl -u sentinel-api.'
else
  command -v start-stop-daemon >/dev/null || fail 'Neither systemd nor start-stop-daemon is available; cannot manage the API lifecycle.'
  /sbin/start-stop-daemon --start --background --make-pidfile --pidfile /run/sentinel-ai.pid --chuid sentinel --startas /usr/local/bin/sentinel-api-run || fail 'Non-systemd API start failed.'
fi
for _ in $(seq 1 40); do curl -fsS http://127.0.0.1:8765/api/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8765/api/health >/dev/null || fail 'API health endpoint did not respond on loopback port 8765.'
curl -fsS http://127.0.0.1:8765/ | grep -qi '<html' || fail 'Production frontend is not being served by the backend.'
chown -R root:root "$APP_BASE"; chown -R root:sentinel "$APP_DIR" "$APP_BASE/venv"; chmod 0640 "$ENV_FILE"
done_step

step 'Recording tested target and installation report'
REPORT="$LOG_DIR/installation-report.txt"
printf '%s\n' "$PROFILE" > "$CONFIG_DIR/install-profile"; chown root:sentinel "$CONFIG_DIR/install-profile"; chmod 0640 "$CONFIG_DIR/install-profile"
{
 echo "SENTINEL R17.9 DEV1 installation"; echo "timestamp_utc=$(date -u +%FT%TZ)"; echo "distribution=${PRETTY_NAME:-$ID}"; echo "distribution_id=$ID"; echo "release=${VERSION_ID:-unknown}"; echo "kernel=$(uname -r)"; echo "architecture=$ARCH"; echo "profile=$PROFILE"; echo "python=$(python3 --version 2>&1)"; if command -v node >/dev/null 2>&1; then echo "node=$(node --version)"; else echo "node=not-installed-prebuilt-frontend"; fi; echo "database_schema=$(runuser -u sentinel -- env SENTINEL_DATA_DIR="$DATA_DIR" PYTHONPATH="$APP_DIR/backend" "$APP_BASE/venv/bin/python" -c 'from app.db import _connection; c=_connection(); print(c.execute("select max(version) from schema_migrations").fetchone()[0]); c.close()')"; if (( HAS_SYSTEMD )); then echo 'service=systemd'; echo "service_state=$(systemctl is-active sentinel-api.service)"; else echo 'service=manual-start-stop-daemon'; fi; echo "frontend=http://127.0.0.1:8765/"; echo "api=http://127.0.0.1:8765/api/health"; echo "install_log=$INSTALL_LOG";
} > "$REPORT"
chown root:sentinel "$REPORT"; chmod 0640 "$REPORT"
progress 100
log 'INSTALLATION COMPLETE'
echo "SENTINEL URL: http://127.0.0.1:8765/"
if (( HAS_SYSTEMD )); then echo "Service: systemctl status sentinel-api"; else echo 'Service: sudo sentinel-admin {start|stop|restart}'; fi
echo "Lifecycle: sudo sentinel {status|start|stop|restart|logs|doctor|repair|backup|restore|upgrade|uninstall}"
echo "Data preserved at: $DATA_DIR"
echo "Configuration: $ENV_FILE (0640 root:sentinel)"
echo "Install log: $INSTALL_LOG"
if [[ -n "$OLD_APP" ]]; then log "Previous application rollback copy retained at $OLD_APP"; fi
trap - ERR
