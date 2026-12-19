#!/usr/bin/env bash
# Daily SQLite backup, 14 days kept. install.sh schedules this with cron.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p backups
STAMP=$(date +%F-%H%M)
# .backup is safe while the app is running (WAL-aware); plain cp is not.
if command -v sqlite3 >/dev/null; then
  sqlite3 data/rozpage.db ".backup backups/rozpage-$STAMP.db"
else
  bun -e "import{Database}from'bun:sqlite';const d=new Database('data/rozpage.db');d.exec(\"VACUUM INTO 'backups/rozpage-$STAMP.db'\")"
fi
find backups -name 'rozpage-*.db' -mtime +14 -delete
