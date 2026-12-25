#!/usr/bin/env bash
# Install the huitzilopochtli engine on an Ubuntu/Debian host.
# Run as root from an unpacked bundle that contains common/ and engine/.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR=/opt/huitzilopochtli/engine
ETC_DIR=/etc/huitzilopochtli
STATE_DIR=/var/lib/huitzilopochtli
BACKUP_DIR=/var/backups/huitzilopochtli
ENV_FILE="$ETC_DIR/engine.env"
UNIT=huitzilopochtli-engine.service
HEALTH_URL="http://127.0.0.1:${HUITZ_PORT:-8080}/health"
SNAPSHOT=""

warn() { echo "WARNING: $*" >&2; }

# Bring the engine unit to the new tree. `enable --now` is a no-op on a unit
# that is already running, which is how a code copy can leave the OLD process
# serving the NEW tree. Enable it, then restart an active unit (its stop drains
# in-flight work) or start a stopped one.
activate_engine() {
  systemctl enable "$UNIT"
  if systemctl is-active --quiet "$UNIT"; then
    echo "engine unit is already active; restarting it to load the new tree"
    systemctl restart "$UNIT"
  else
    echo "engine unit is not active; starting it"
    systemctl start "$UNIT"
  fi
}

# v1.4.1 refuses to start on a non-loopback plaintext bind without TLS, and
# rejects a non-loopback HTTP workshop portal unless its origin is explicitly
# allowed. Catch that before the restart so an upgrade cannot leave the live
# unit cycling; use the same explicit opt-ins the engine reads.
preflight_engine_env() {
  local file="$1"
  local bind="" tls_cert="" tls_key="" allow="" origins="" url="" client_ca=""
  local hostport="" host="" origin=""
  [[ -f "$file" ]] || { warn "no engine env at $file; skipping env preflight"; return 0; }
  bind="$(grep -E '^HUITZILOPOCHTLI_BIND=' "$file" | tail -1 | cut -d= -f2- || true)"
  tls_cert="$(grep -E '^HUITZILOPOCHTLI_TLS_CERT=' "$file" | tail -1 | cut -d= -f2- || true)"
  tls_key="$(grep -E '^HUITZILOPOCHTLI_TLS_KEY=' "$file" | tail -1 | cut -d= -f2- || true)"
  client_ca="$(grep -E '^HUITZILOPOCHTLI_TLS_CLIENT_CA=' "$file" | tail -1 | cut -d= -f2- || true)"
  allow="$(grep -E '^HUITZILOPOCHTLI_ALLOW_PLAINTEXT=' "$file" | tail -1 | cut -d= -f2- || true)"
  origins="$(grep -E '^HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS=' "$file" | tail -1 | cut -d= -f2- || true)"
  url="$(grep -E '^HUITZILOPOCHTLI_WORKSHOP_URL=' "$file" | tail -1 | cut -d= -f2- || true)"
  if [[ -n "$client_ca" && ( -z "$tls_cert" || -z "$tls_key" ) ]]; then
    echo "ERROR: HUITZILOPOCHTLI_TLS_CLIENT_CA is set without HUITZILOPOCHTLI_TLS_CERT/HUITZILOPOCHTLI_TLS_KEY; the engine would refuse to start (mTLS needs a TLS listener)." >&2
    return 1
  fi
  if [[ -n "$client_ca" ]]; then
    warn "HUITZILOPOCHTLI_TLS_CLIENT_CA is set: every client, including this script's loopback health checks, must present a certificate signed by that CA (pass curl flags via HUITZ_CURL_ARGS)"
  fi
  case "$bind" in
    ""|localhost|::1|127.*) ;;
    *)
      if [[ -z "$tls_cert" || -z "$tls_key" ]] && [[ "$allow" != "1" ]]; then
        echo "ERROR: HUITZILOPOCHTLI_BIND=$bind is non-loopback without TLS and without HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1; the engine would refuse to start. Set both TLS vars, bind to loopback, or set the explicit plaintext opt-in (lab/range only)." >&2
        return 1
      fi
      ;;
  esac
  if [[ "$url" == http://* ]]; then
    hostport="${url#http://}"
    hostport="${hostport%%/*}"
    host="${hostport%%:*}"
    case "$host" in
      "127."*|localhost|portal) ;;
      *)
        origin="http://${hostport}"
        if [[ ",${origins// /}," != *",${origin},"* ]]; then
          echo "ERROR: HUITZILOPOCHTLI_WORKSHOP_URL=$url is plain HTTP on a non-loopback origin; add ${origin} to HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS (comma-separated) or use HTTPS before restarting the engine." >&2
          return 1
        fi
        ;;
    esac
  fi
  return 0
}

# Firewall setup is optional. Not every engine host has ufw installed (the
# 2026-12-03 target did not), and a missing or unhappy firewall must never fail
# a code deploy.
configure_firewall() {
  if ! command -v ufw >/dev/null 2>&1; then
    warn "ufw is not installed; skipping firewall setup and continuing the deploy"
    return 0
  fi
  ufw allow 22/tcp >/dev/null 2>&1 \
    || warn "ufw could not allow 22/tcp; continuing without that rule"
  local port="${HUITZ_PORT:-8080}"
  local sources="${HUITZ_FIREWALL_SOURCES:-}"
  if [[ -n "$sources" ]]; then
    # H-02: restrict the engine port to named sources (e.g. the edge proxy's
    # addresses) instead of opening it to every host that can route to the
    # origin. Remove any previous broad rule for this port first.
    ufw delete allow "${port}/tcp" >/dev/null 2>&1 || true
    local src
    local -a src_arr
    IFS=',' read -ra src_arr <<< "$sources"
    for src in "${src_arr[@]}"; do
      src="${src//[[:space:]]/}"
      [[ -z "$src" ]] && continue
      ufw allow from "$src" to any port "$port" proto tcp >/dev/null 2>&1 \
        || warn "ufw could not allow $src to port $port; continuing without that rule"
    done
  else
    ufw allow "${port}/tcp" >/dev/null 2>&1 \
      || warn "ufw could not allow ${port}/tcp; continuing without that rule"
    # H-02: warn when the port is open to every source on a non-loopback
    # bind — anyone who can reach the origin directly bypasses every edge
    # control (WAF, rate limits, TLS termination). The env-file default keeps
    # this function runnable standalone (the install tests extract it).
    local bind="" env_file="${ENV_FILE:-/etc/huitzilopochtli/engine.env}"
    [[ -f "$env_file" ]] \
      && bind="$(grep -E '^HUITZILOPOCHTLI_BIND=' "$env_file" | tail -1 | cut -d= -f2- || true)"
    case "$bind" in
      ""|localhost|::1|127.*) ;;
      *) warn "engine port $port is open to ALL sources on bind ${bind}; set HUITZ_FIREWALL_SOURCES (comma-separated IPs/CIDRs, e.g. the edge proxy) or HUITZILOPOCHTLI_TLS_CLIENT_CA (mTLS) to restrict origin access" ;;
    esac
  fi
  ufw --force enable >/dev/null 2>&1 \
    || warn "ufw could not be enabled; continuing the deploy"
  return 0
}

if [[ "$(id -u)" -ne 0 ]]; then
  echo "install.sh must run as root" >&2
  exit 1
fi

# Report what is live before the code underneath it moves. This used to be a
# refusal, because the swap killed the process mid-request; a reload now drains
# in-flight work instead (engine/server.py) and a live competition's pools,
# clocks, claims and scores all survive in SQLite and on the portal. So: a
# report, not a gate. See engine/deploy/guard.py.
PRE_FLIGHT=0
if HEALTH=$(curl -fsS --max-time 3 ${HUITZ_CURL_ARGS:-} "$HEALTH_URL" 2>/dev/null); then
  PRE_FLIGHT=1
  printf '%s' "$HEALTH" | python3 "$SRC_DIR/engine/deploy/guard.py" || true
fi

# Whether /health is answered by a process started after $1. A code copy that
# never restarted the unit is exactly as healthy as a real upgrade, and keeps
# serving the old tree -- so "200 OK" alone proves nothing.
health_is_newer_than() {
  python3 -c '
import json, sys
try:
    payload = json.loads(sys.argv[1])
    floor = float(sys.argv[2])
except Exception:
    sys.exit(1)
sys.exit(0 if float(payload.get("started_at") or 0.0) >= floor - 1.0 else 1)
' "$1" "$2"
}

rollback_hint() {
  [[ -n "$SNAPSHOT" && -f "$SNAPSHOT" ]] || return 0
  echo "Rollback to the tree that was live before this run:" >&2
  echo "  tar xzf $SNAPSHOT -C /opt && chmod -R a-w /opt/huitzilopochtli && systemctl restart $UNIT" >&2
}

# apt is for provisioning a fresh host, not for upgrading code. On an upgrade it
# is a hazard: `apt-get install python3` pulls whatever is pending, so a routine
# code reload can swap the interpreter under a live engine (this host had 31
# upgrades queued, 3 of them python/glibc). Upgrades get the packages they
# already have and say so; run the apt line yourself when you want it.
if [[ -f "$APP_DIR/engine/server.py" ]]; then
  echo "upgrade: leaving packages alone (python3=$(python3 -V 2>&1));" \
       "run apt-get manually if this host still needs provisioning" >&2
else
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    python3 python3-yaml ca-certificates curl qemu-guest-agent chrony >/dev/null
  # Firewall setup is optional (see configure_firewall), so installing ufw is
  # best-effort too: a host that cannot provide it must still deploy.
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >/dev/null 2>&1 \
    || warn "ufw could not be installed; firewall setup will be skipped"
fi

id -u huitz >/dev/null 2>&1 || useradd --system --home "$STATE_DIR" --shell /usr/sbin/nologin huitz
install -d -o root -g root -m 755 /opt/huitzilopochtli
install -d -o root -g root -m 755 "$APP_DIR" "$APP_DIR/common" "$APP_DIR/engine" "$APP_DIR/deploy"
install -d -o huitz -g huitz -m 700 "$STATE_DIR" "$BACKUP_DIR"
# Snapshot the tree that is live right before it is replaced. If the new build
# does not come back up, rollback is one printed command instead of an operator
# reconstructing a half-copied /opt over live competitions.
if [[ "$PRE_FLIGHT" = 1 && -d "$APP_DIR/engine" ]]; then
  SNAPSHOT="$BACKUP_DIR/pre-redeploy-$(date -u +%Y%m%dT%H%M%SZ)-opt.tgz"
  tar czf "$SNAPSHOT" -C /opt huitzilopochtli 2>/dev/null || SNAPSHOT=""
fi
chmod -R u+w "$APP_DIR" 2>/dev/null || true
cp -a "$SRC_DIR/common/." "$APP_DIR/common/"
cp -a "$SRC_DIR/engine/." "$APP_DIR/engine/"
cp -a "$SRC_DIR/engine/deploy/." "$APP_DIR/deploy/"
# The engine serves exactly what boxes/ holds (admin picker), so the bundle
# must carry it.
if [[ -d "$SRC_DIR/boxes" ]]; then
  install -d -o root -g root -m 755 "$APP_DIR/boxes"
  cp -a "$SRC_DIR/boxes/." "$APP_DIR/boxes/"
else
  echo "WARNING: bundle has no boxes/ folder; the admin picker will be empty" >&2
fi
# Build identity. /health and the admin dashboard report this file's commit, so
# leaving the previous build's copy in place makes a fresh deploy read as the
# old build -- and a missing one reads as unknown.
if [[ -f "$SRC_DIR/build_info.json" ]]; then
  install -m 644 -o root -g root "$SRC_DIR/build_info.json" "$APP_DIR/build_info.json"
else
  echo "WARNING: bundle has no build_info.json; /health cannot report the build" >&2
fi
chown -R root:root /opt/huitzilopochtli
# cp -a preserves the source's modes, and a brand-new module carried in at 0600
# makes the unit fail to import as huitz — the one way a code copy really can
# take a live engine down. Normalize, then restore the read-only posture.
chmod -R u+rwX,go+rX /opt/huitzilopochtli
chmod -R a-w /opt/huitzilopochtli
install -d -o root -g huitz -m 750 "$ETC_DIR"

if [[ "$PRE_FLIGHT" = 1 ]]; then
  # Prove the new tree is loadable BEFORE the live process is asked to hand
  # over. The engine imports every one of its modules once at start, so what is
  # checked here is what would run.
  unreadable=$(find "$APP_DIR" -name '*.py' ! -perm -o=r 2>/dev/null | head -5)
  if [[ -n "$unreadable" ]]; then
    echo "ERROR: the unit was NOT restarted; these files are not readable by" >&2
    echo "the huitz service user:" >&2
    printf '%s\n' "$unreadable" | sed 's/^/  /' >&2
    exit 1
  fi
  IMPORT_LOG=$(mktemp)
  if ! python3 -B -c "import sys; sys.path.insert(0, '$APP_DIR'); import engine.server" \
       >"$IMPORT_LOG" 2>&1; then
    echo "ERROR: the unit was NOT restarted; the new tree does not import:" >&2
    tail -5 "$IMPORT_LOG" >&2
    rollback_hint
    rm -f "$IMPORT_LOG"
    exit 1
  fi
  rm -f "$IMPORT_LOG"
fi

if [[ ! -f "$ENV_FILE" ]]; then
  ADMIN_PASS="${HUITZ_ADMIN_PASSWORD:-$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')}"
  ADMIN_TOKEN="${HUITZ_ADMIN_TOKEN:-$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')}"
  SERVER_SECRET="${HUITZ_SERVER_SECRET:-$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')}"
  # H-07: the audit chain HMAC key lives outside the database on fresh hosts.
  # Deliberately generated only here, not on upgrades: adding it to an
  # engine.env whose database already chained rows under a generated key
  # would change the key and break verification of those rows.
  AUDIT_KEY="${HUITZ_AUDIT_KEY:-$(python3 -c 'import secrets;print(secrets.token_hex(32))')}"
  cat > "$ENV_FILE" <<EOF
HUITZILOPOCHTLI_BIND=${HUITZ_BIND:-0.0.0.0}
HUITZILOPOCHTLI_PORT=${HUITZ_PORT:-8080}
HUITZILOPOCHTLI_DB_PATH=$STATE_DIR/engine.db
HUITZILOPOCHTLI_ADMIN_USER=${HUITZ_ADMIN_USER:-admin}
HUITZILOPOCHTLI_ADMIN_PASSWORD=$ADMIN_PASS
HUITZILOPOCHTLI_ADMIN_TOKEN=$ADMIN_TOKEN
HUITZILOPOCHTLI_SERVER_SECRET=$SERVER_SECRET
# H-07 audit chain key (keep stable across restarts; see engine.env.example)
HUITZILOPOCHTLI_AUDIT_KEY=$AUDIT_KEY
HUITZILOPOCHTLI_CHECKIN_INTERVAL_S=${HUITZ_CHECKIN_INTERVAL_S:-60}
HUITZILOPOCHTLI_RATE_LIMIT_PER_MIN=600
HUITZILOPOCHTLI_RATE_BURST=100
HUITZILOPOCHTLI_MAX_CONNS=128
HUITZILOPOCHTLI_MAX_VERIFY=4
HUITZILOPOCHTLI_WORKSHOP_URL=${HUITZ_WORKSHOP_URL:-}
# v1.4.1 opt-ins (leave empty/absent unless this deployment explicitly needs them)
HUITZILOPOCHTLI_ALLOW_PLAINTEXT=${HUITZ_ALLOW_PLAINTEXT:-}
HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS=${HUITZ_WORKSHOP_ALLOWED_ORIGINS:-}
HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD=${HUITZ_WORKSHOP_ADMIN_PASSWORD:-}
# Shared with the portal's HUITZ_PREBIND_SECRET; one side only is harmless
# (manual join), but you want both.
HUITZILOPOCHTLI_WORKSHOP_SECRET=${HUITZ_WORKSHOP_SECRET:-}
HUITZILOPOCHTLI_SWEEP_INTERVAL_S=${HUITZ_SWEEP_INTERVAL_S:-15}
HUITZILOPOCHTLI_PUBLIC_URL=${HUITZ_PUBLIC_URL:-}
HUITZILOPOCHTLI_POOLS_FILE=$ETC_DIR/pools.yaml
# Optional override for the scenario source folder (default: <app dir>/boxes).
#HUITZILOPOCHTLI_BOXES_DIR=/opt/huitzilopochtli/engine/boxes
EOF
  chmod 600 "$ENV_FILE"
  chown root:root "$ENV_FILE"
  install -m 600 /dev/null /root/huitz-engine-credentials.txt
  cat > /root/huitz-engine-credentials.txt <<EOF
HUITZILOPOCHTLI_ADMIN_USER=${HUITZ_ADMIN_USER:-admin}
HUITZILOPOCHTLI_ADMIN_PASSWORD=$ADMIN_PASS
HUITZILOPOCHTLI_ADMIN_TOKEN=$ADMIN_TOKEN
EOF
  chmod 600 /root/huitz-engine-credentials.txt
fi
# Older installs may predate header-token authentication. Add the same random
# credential to their env and root-only credentials file instead of leaving the
# first admin request as an opaque 403.
if ! grep -q '^HUITZILOPOCHTLI_ADMIN_TOKEN=' "$ENV_FILE"; then
  ADMIN_TOKEN="${HUITZ_ADMIN_TOKEN:-$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')}"
  printf 'HUITZILOPOCHTLI_ADMIN_TOKEN=%s\n' "$ADMIN_TOKEN" >> "$ENV_FILE"
  if [[ ! -f /root/huitz-engine-credentials.txt ]]; then
    install -m 600 /dev/null /root/huitz-engine-credentials.txt
  fi
  {
    printf 'HUITZILOPOCHTLI_ADMIN_USER=%s\n' "${HUITZ_ADMIN_USER:-admin}"
    printf 'HUITZILOPOCHTLI_ADMIN_TOKEN=%s\n' "$ADMIN_TOKEN"
  } >> /root/huitz-engine-credentials.txt
  chmod 600 /root/huitz-engine-credentials.txt
  chown root:root /root/huitz-engine-credentials.txt
fi
# Re-tighten on every install, including upgrades onto an existing engine.env.
# The first-creation block above alone lets a drifted 0644 file keep exposing
# ADMIN_PASSWORD and SERVER_SECRET after later deploys.
chmod 600 "$ENV_FILE"
chown root:root "$ENV_FILE"

# Upgrades keep the old engine.env. If the operator explicitly supplied a
# v1.4.1 opt-in on this run, add it without disturbing existing values.
if ! grep -q '^HUITZILOPOCHTLI_ALLOW_PLAINTEXT=' "$ENV_FILE" \
   && [[ -n "${HUITZ_ALLOW_PLAINTEXT:-}" ]]; then
  printf 'HUITZILOPOCHTLI_ALLOW_PLAINTEXT=%s\n' "$HUITZ_ALLOW_PLAINTEXT" >> "$ENV_FILE"
fi
if ! grep -q '^HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS=' "$ENV_FILE" \
   && [[ -n "${HUITZ_WORKSHOP_ALLOWED_ORIGINS:-}" ]]; then
  printf 'HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS=%s\n' \
    "$HUITZ_WORKSHOP_ALLOWED_ORIGINS" >> "$ENV_FILE"
fi
if ! grep -q '^HUITZILOPOCHTLI_POOLS_FILE=' "$ENV_FILE"; then
  printf 'HUITZILOPOCHTLI_POOLS_FILE=%s\n' "$ETC_DIR/pools.yaml" >> "$ENV_FILE"
fi
if [[ -n "${HUITZ_POOLS_FILE:-}" && -f "$HUITZ_POOLS_FILE" ]]; then
  install -m 600 "$HUITZ_POOLS_FILE" "$ETC_DIR/pools.yaml"
elif [[ ! -f "$ETC_DIR/pools.yaml" ]]; then
  printf 'scenarios: {}\n' > "$ETC_DIR/pools.yaml"
  chmod 600 "$ETC_DIR/pools.yaml"
fi
chown huitz:huitz "$ETC_DIR/pools.yaml"
chmod 600 "$ETC_DIR/pools.yaml"

install -m 644 "$APP_DIR/deploy/huitzilopochtli-engine.service" /etc/systemd/system/
install -m 644 "$APP_DIR/deploy/huitzilopochtli-backup.service" /etc/systemd/system/
install -m 644 "$APP_DIR/deploy/huitzilopochtli-backup.timer" /etc/systemd/system/
# P2 #21: cap file-based stdout/stderr logs where logrotate exists. The
# shipped unit logs to the journal (bounded by journald.conf); this covers
# deployments that redirect output to /var/log/huitzilopochtli/.
if command -v logrotate >/dev/null 2>&1; then
  install -m 644 "$APP_DIR/deploy/huitzilopochtli-engine.logrotate" \
    /etc/logrotate.d/huitzilopochtli-engine \
    || warn "could not install the logrotate config; continuing without it"
else
  warn "logrotate is not installed; file-based engine logs are unrotated (journald logs are bounded by journald.conf)"
fi
systemctl daemon-reload

preflight_engine_env "$ENV_FILE" || exit 1

PRE_RESTART_EPOCH=$(date +%s)
activate_engine
systemctl enable huitzilopochtli-backup.timer
systemctl start huitzilopochtli-backup.timer

configure_firewall

# serve_forever is up within a second, but a failed import leaves the unit
# cycling under Restart=on-failure, so poll for a healthy *new* process rather
# than sleeping once. The unit must be active AND the engine port must answer.
echo "waiting for the engine to come back up…"
HEALTH=""
for _ in $(seq 1 60); do
  if systemctl is-active --quiet "$UNIT"; then
    if NEW=$(curl -fsS --max-time 2 ${HUITZ_CURL_ARGS:-} "$HEALTH_URL" 2>/dev/null); then
      if [[ "$PRE_FLIGHT" != 1 ]] || health_is_newer_than "$NEW" "$PRE_RESTART_EPOCH"; then
        HEALTH="$NEW"
        break
      fi
    fi
  fi
  sleep 0.5
done

if [[ -z "$HEALTH" ]]; then
  UNIT_STATE=$(systemctl is-active "$UNIT" 2>/dev/null || true)
  echo "ERROR: $UNIT did not come back healthy on $HEALTH_URL" >&2
  echo "  systemctl is-active $UNIT: ${UNIT_STATE:-unknown}" >&2
  journalctl -u "$UNIT" -n 30 --no-pager >&2 2>/dev/null || true
  rollback_hint
  exit 1
fi

# Re-check both halves explicitly after the poll, so a deploy cannot report
# success on an active unit that is not answering (or a transient answer from a
# process systemd is about to replace).
if ! systemctl is-active --quiet "$UNIT"; then
  UNIT_STATE=$(systemctl is-active "$UNIT" 2>/dev/null || true)
  echo "ERROR: $UNIT is not active after install (systemctl is-active: ${UNIT_STATE:-unknown})" >&2
  journalctl -u "$UNIT" -n 30 --no-pager >&2 2>/dev/null || true
  rollback_hint
  exit 1
fi
echo "verified: $UNIT is active and $HEALTH_URL answered on port ${HUITZ_PORT:-8080}"

printf '%s\n' "$HEALTH" | python3 -c '
import json, sys
d = json.load(sys.stdin)
live = int(d.get("live") or 0)
print("engine installed and healthy: build %s, %d live competition(s) carried through the reload"
      % (d.get("commit") or "unknown", live))
'
