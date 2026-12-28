#!/usr/bin/env bash
# ZEINX SIEM installer (Kali / Debian / Ubuntu). Safe to run more than once.
# Usage: bash install.sh      (as your normal user, it asks for sudo when needed)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$ROOT/backend"; FRONTEND="$ROOT/frontend"; BACKUP="$ROOT/database/zeinx_siem_backup.sql"
say(){ printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die(){ printf '\n\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
pg(){ if [ -n "$SUDO" ]; then sudo -u postgres "$@"; else su postgres -s /bin/sh -c "$(printf '%q ' "$@")"; fi; }
ask(){ local a=""; read -r -p "$1 " a || true; printf '%s' "$a"; }

command -v apt-get >/dev/null || die "This installer supports Debian/Ubuntu/Kali only. See README.md."

say "Installing system packages"
$SUDO apt-get update -qq || echo "warning: apt-get update failed, continuing"
$SUDO apt-get install -y python3 python3-venv python3-pip postgresql nmap rsyslog openssl curl iproute2
command -v node >/dev/null && command -v npm >/dev/null || $SUDO apt-get install -y nodejs npm
node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit((a===20&&b>=19)||(a===22&&b>=12)||a>22?0:1)' \
  || die "Node $(node -v) is too old. Install Node 22 or newer (https://nodejs.org/en/download), then run install.sh again."

say "Starting services"
$SUDO systemctl enable --now postgresql rsyslog 2>/dev/null || {
  $SUDO service postgresql start; $SUDO service rsyslog start || true; }
for _ in $(seq 30); do pg psql -tAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
PGPORT_NUM="$(cd /tmp && pg psql -tAc 'show port')" || die "PostgreSQL is not running."

say "Python environment"
if ! "$BACKEND/venv/bin/python" -m pip --version >/dev/null 2>&1; then
  rm -rf "$BACKEND/venv"; python3 -m venv "$BACKEND/venv"
fi
"$BACKEND/venv/bin/python" -m pip install -q -r "$BACKEND/requirements.txt"

say "Frontend packages"
(cd "$FRONTEND" && npm ci --no-audit --no-fund)

say "Database and configuration"
ENVF="$BACKEND/.env"
envget(){ sed -n "s/^$1=//p" "$ENVF" 2>/dev/null | head -1; }
db(){ PGPASSWORD="$(envget DB_PASSWORD)" psql -h "$(envget DB_HOST)" -p "$(envget DB_PORT)" \
      -U "$(envget DB_USER)" -d "$(envget DB_NAME)" -v ON_ERROR_STOP=1 "$@"; }
has_schema(){ [ "$(db -tAc "select to_regclass('public.users') is not null" 2>/dev/null)" = t ]; }

if [ -f "$ENVF" ] && db -tAc 'select 1' >/dev/null 2>&1; then
  echo "Existing .env works, keeping it."
else
  cd /tmp
  if [ "$(pg psql -tAc "select 1 from pg_database where datname='zeinx_siem'")" = 1 ]; then
    OWNER="$(pg psql -tAc "select pg_get_userbyid(datdba) from pg_database where datname='zeinx_siem'")"
    [ "$OWNER" = zeinx ] || die "A database 'zeinx_siem' already exists (owner: $OWNER). Nothing was changed.
Rename it, then run install.sh again:
  sudo -u postgres psql -c 'ALTER DATABASE zeinx_siem RENAME TO zeinx_siem_old;'"
  fi
  DBPASS="$(openssl rand -hex 24)"
  if [ "$(pg psql -tAc "select 1 from pg_roles where rolname='zeinx'")" != 1 ]; then pg createuser zeinx; fi
  echo "ALTER ROLE zeinx LOGIN PASSWORD '$DBPASS';" | pg psql -q -v ON_ERROR_STOP=1
  [ "$(pg psql -tAc "select 1 from pg_database where datname='zeinx_siem'")" = 1 ] || pg createdb -O zeinx zeinx_siem

  CIDR=""
  DEV="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
  if [ -n "$DEV" ]; then
    ADDR="$(ip -4 -o addr show dev "$DEV" | awk '{print $4; exit}')"
    CIDR="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$ADDR")"
    case "$(ask "Allow network discovery to scan $CIDR? Only if this is YOUR network [y/N]:")" in
      y|Y) ;; *) CIDR="" ;;
    esac
  fi
  [ -f "$ENVF" ] && cp "$ENVF" "$ENVF.old"
  ( umask 077; cat > "$ENVF" <<CFG
DB_HOST=localhost
DB_PORT=$PGPORT_NUM
DB_NAME=zeinx_siem
DB_USER=zeinx
DB_PASSWORD=$DBPASS
AUTH_LOG_PATH=/var/log/auth.log
LOCAL_HOSTNAME=kali-local
JWT_SECRET=$(openssl rand -hex 32)
NETWORK_CIDR=$CIDR
ABUSEIPDB_API_KEY=
API_HOST=127.0.0.1
CFG
  )
  cd "$ROOT"
fi

NEED_PASSWORD=0
if has_schema; then
  echo "Database already has data, not touching it."
else
  MODE=n
  if [ -f "$BACKUP" ]; then
    MODE="$(ask "Restore your old data (alerts, logs, rules, admin password) from the backup? [Y/n]:")"
  fi
  if [ -f "$BACKUP" ] && [[ ! "$MODE" =~ ^[nN]$ ]]; then
    # Drop statements that only work on the source server (PG version / superuser owner)
    CLEAN="$(mktemp)"
    sed -E '/^\\(un)?restrict /d; /^SET transaction_timeout/d; /^ALTER .* OWNER TO /d; /^COMMENT ON EXTENSION /d' "$BACKUP" > "$CLEAN"
    db -q --single-transaction -f "$CLEAN" >/dev/null
    rm -f "$CLEAN"
    # Adds only what is missing; also avoids a false "silent source" alert from old timestamps
    db -q --single-transaction -v local_host="$(envget LOCAL_HOSTNAME)" -f "$BACKEND/migrations/007_default_rules_and_sources.sql" \
      -f "$BACKEND/migrations/008_success_after_failures.sql" \
      -f "$BACKEND/migrations/009_windows_rules.sql"
    db -q -c 'UPDATE log_sources SET last_ingested_at = NULL'
  else
    ARGS=(); for f in "$BACKEND"/migrations/*.sql; do ARGS+=(-f "$f"); done
    db -q --single-transaction -v local_host="$(envget LOCAL_HOSTNAME)" "${ARGS[@]}" >/dev/null
    NEED_PASSWORD=1
  fi
fi

[ "$(db -tAc "select count(*) from users where username='admin' and password_hash like 'REPLACE%'")" = 0 ] || NEED_PASSWORD=1
if [ "$NEED_PASSWORD" = 1 ]; then
  say "Set the admin password (8+ characters)"
  "$BACKEND/venv/bin/python" "$BACKEND/scripts/set_admin_password.py"
  [ "$(db -tAc "select count(*) from users where username='admin' and password_hash like 'REPLACE%'")" = 0 ] \
    || die "Password was not set. Run install.sh again."
fi

say "Done. Start the program with:  bash start.sh"
