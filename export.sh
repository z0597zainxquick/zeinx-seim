#!/usr/bin/env bash
# Builds a clean transfer archive (code + fresh database backup) next to the project folder.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
envget(){ sed -n "s/^$1=//p" "$ROOT/backend/.env" | head -1; }
mkdir -p "$ROOT/database"
TMP="$(mktemp)"
PGPASSWORD="$(envget DB_PASSWORD)" pg_dump -h "$(envget DB_HOST)" -p "$(envget DB_PORT)" -U "$(envget DB_USER)" \
  --no-owner --no-privileges "$(envget DB_NAME)" > "$TMP"
mv "$TMP" "$ROOT/database/zeinx_siem_backup.sql"
OUT="$(dirname "$ROOT")/zeinx-transfer-$(date +%Y%m%d).tar.gz"
( umask 077; tar -czf "$OUT" -C "$(dirname "$ROOT")" --exclude=venv --exclude=node_modules --exclude=dist \
  --exclude=__pycache__ --exclude=.env --exclude=.env.old --exclude=agents.json "$(basename "$ROOT")" )
echo "Created: $OUT  (contains your data and password hashes, keep it private)"
