#!/usr/bin/env bash
# Starts backend + frontend. Ctrl+C stops both.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$ROOT/backend/venv/bin/python"
die(){ echo "ERROR: $*" >&2; exit 1; }
[ -x "$PY" ] && [ -f "$ROOT/backend/.env" ] && [ -d "$ROOT/frontend/node_modules" ] || die "Run 'bash install.sh' first."
SUDO=""; [ "$(id -u)" -ne 0 ] && { SUDO="sudo"; sudo -v; }
$SUDO systemctl start postgresql rsyslog 2>/dev/null || { $SUDO service postgresql start; $SUDO service rsyslog start || true; }
if curl -s -o /dev/null http://127.0.0.1:8000/health; then die "Port 8000 is already in use (is ZEINX already running?)"; fi

cleanup(){ trap - EXIT INT TERM; $SUDO pkill -f "$PY app/main.py" 2>/dev/null || true; kill "${FRONT:-}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

(cd "$ROOT/backend" && exec $SUDO "$PY" app/main.py) &
BACK=$!
for _ in $(seq 30); do
  curl -sf -o /dev/null http://127.0.0.1:8000/health && break
  kill -0 $BACK 2>/dev/null || die "Backend failed to start (see messages above)."
  sleep 1
done
curl -sf -o /dev/null http://127.0.0.1:8000/health || die "Backend did not answer on port 8000."

(cd "$ROOT/frontend" && exec node node_modules/vite/bin/vite.js --port 5173 --strictPort) &
FRONT=$!
printf '\n  Open:  http://localhost:5173\n\n'
wait -n $BACK $FRONT
