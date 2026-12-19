#!/usr/bin/env bash
# RozPage VPS installer — Ubuntu 24.04, run as root from /opt/rozpage:
#   bash install.sh yourdomain.com
set -euo pipefail
DOMAIN="${1:?Usage: bash install.sh yourdomain.com}"
cd "$(dirname "$0")"
apt-get update -y && apt-get install -y curl unzip sqlite3 debian-keyring debian-archive-keyring apt-transport-https
# Bun (the only runtime; the app has no npm packages)
if ! command -v bun >/dev/null; then curl -fsSL https://bun.sh/install | bash; fi
export PATH="$HOME/.bun/bin:$PATH"
# Caddy (automatic HTTPS)
if ! command -v caddy >/dev/null; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y && apt-get install -y caddy
fi
# Secret is generated ON the server and never printed.
if [ ! -f .env ]; then
  umask 077
  printf 'TOKEN_SECRET=%s\nDATA_DIR=%s/data\nPORT=8080\n' "$(openssl rand -base64 48 | tr -d '\n')" "$(pwd)" > .env
  echo "Created .env with a fresh TOKEN_SECRET. Back this file up in your password manager."
fi
mkdir -p data backups
cat > /etc/systemd/system/rozpage.service <<UNIT
[Unit]
Description=RozPage
After=network.target
[Service]
WorkingDirectory=$(pwd)
EnvironmentFile=$(pwd)/.env
ExecStart=$HOME/.bun/bin/bun server.js
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
sed "s/yourdomain.com/$DOMAIN/" Caddyfile.example > /etc/caddy/Caddyfile
systemctl daemon-reload
systemctl enable --now rozpage
systemctl reload caddy || systemctl restart caddy
( crontab -l 2>/dev/null | grep -v rozpage/backup || true; echo "15 3 * * * $(pwd)/backup.sh # rozpage/backup" ) | crontab -
sleep 2
curl -fsS http://127.0.0.1:8080/api/health && echo
echo "RozPage is running. Open https://$DOMAIN now and create the Owner account BEFORE sharing the link."
