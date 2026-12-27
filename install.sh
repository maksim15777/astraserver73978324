#!/usr/bin/env bash
set -euo pipefail

repo=https://github.com/maksim15777/astraserver73978324.git
host="" email="" key_file="" google_file=""
while (($#)); do
  case "$1" in
    --host) host="${2:?Missing host}"; shift 2 ;;
    --email) email="${2:?Missing email}"; shift 2 ;;
    --key-file) key_file="${2:?Missing key file}"; shift 2 ;;
    --google-file) google_file="${2:?Missing Google file}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID == 0 ]] || { echo "Run as root." >&2; exit 1; }
[[ -n $host && -n $email ]] || { echo "Usage: install.sh --host DOMAIN_OR_PUBLIC_IPV4 --email EMAIL [--key-file FILE] [--google-file FILE]" >&2; exit 2; }
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$ && $email =~ ^[^[:space:]]+@[^[:space:]]+$ ]] || { echo "Invalid host or email." >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git nginx python3 python3-venv ca-certificates
python3 - "$host" <<'PY'
import ipaddress, re, sys
h=sys.argv[1]
try:
    ip=ipaddress.ip_address(h)
    if ip.version != 4 or not ip.is_global: raise SystemExit("A public IPv4 is required.")
except ValueError:
    if len(h)>253 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x) for x in h.split(".")):
        raise SystemExit("Invalid domain.")
PY
if [[ -z $key_file ]]; then key_file=/etc/astraai/server.env; fi
[[ -f $key_file ]] || { echo "Provide --key-file with ASTRA_UPSTREAM_API_KEY." >&2; exit 1; }
python3 - "$key_file" <<'PY'
import re, sys
from pathlib import Path
if not re.fullmatch(r"ASTRA_UPSTREAM_API_KEY=[A-Za-z0-9._-]{12,256}\s*", Path(sys.argv[1]).read_text()):
    raise SystemExit("Invalid key file format.")
PY

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
git clone --depth 1 "$repo" "$tmp/source"
for file in server.py proxy.py google_oauth.py; do [[ -f "$tmp/source/$file" ]]; done
id astraai >/dev/null 2>&1 || useradd --system --home /var/lib/astraai --shell /usr/sbin/nologin astraai
install -d -m 755 /opt/astraai
install -d -m 750 -o astraai -g astraai /var/lib/astraai
install -d -m 750 -o root -g astraai /etc/astraai
for file in server.py proxy.py google_oauth.py; do install -m 644 "$tmp/source/$file" "/opt/astraai/$file"; done
if [[ $(realpath "$key_file") != /etc/astraai/server.env ]]; then
  install -m 600 "$key_file" /etc/astraai/server.env
fi
chmod 600 /etc/astraai/server.env
{
  printf 'ASTRA_PUBLIC_URL=https://%s\n' "$host"
  printf 'ASTRA_DEMO_BILLING=0\n'
  if [[ -n $google_file ]]; then
    install -m 640 -o root -g astraai "$google_file" /etc/astraai/google.json
  fi
  if [[ -f /etc/astraai/google.json ]]; then
    printf 'ASTRA_GOOGLE_OAUTH_FILE=/etc/astraai/google.json\n'
  fi
} > /etc/astraai/public.env
chmod 600 /etc/astraai/public.env
cat > /etc/systemd/system/astraai.service <<'UNIT'
[Unit]
Description=AstraAI API server
After=network-online.target
Wants=network-online.target
[Service]
User=astraai
Group=astraai
WorkingDirectory=/opt/astraai
EnvironmentFile=/etc/astraai/server.env
EnvironmentFile=/etc/astraai/public.env
ExecStart=/usr/bin/python3 /opt/astraai/server.py --port 8765 --db /var/lib/astraai/accounts.sqlite
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/astraai
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now astraai
systemctl restart astraai
install -d -m 755 /var/www/astra-acme
site=/etc/nginx/sites-available/astraai
cat > /etc/nginx/conf.d/astraai-limits.conf <<'NGINX'
limit_req_zone $binary_remote_addr zone=astra_auth:10m rate=60r/m;
limit_req_zone $binary_remote_addr zone=astra_chat:10m rate=30r/m;
NGINX
cat > "$site" <<NGINX
server {
    listen 80;
    server_name $host;
    location /.well-known/acme-challenge/ { root /var/www/astra-acme; }
    location / { return 503; }
}
NGINX
ln -sfn "$site" /etc/nginx/sites-enabled/astraai
nginx -t
systemctl reload nginx
python3 -m venv /opt/astraai-certbot
/opt/astraai-certbot/bin/pip install --quiet 'certbot>=5.4'
cert=(/opt/astraai-certbot/bin/certbot certonly --non-interactive --agree-tos --email "$email" --webroot -w /var/www/astra-acme --cert-name "$host")
if [[ $host =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  cert+=(--preferred-profile shortlived --ip-address "$host")
else
  cert+=(-d "$host")
fi
"${cert[@]}"
cat > "$site" <<NGINX
server {
    listen 80;
    server_name $host;
    location /.well-known/acme-challenge/ { root /var/www/astra-acme; }
    location / { return 301 https://$host\$request_uri; }
}
server {
    listen 443 ssl;
    server_name $host;
    ssl_certificate /etc/letsencrypt/live/$host/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$host/privkey.pem;
    client_max_body_size 4m;
    location ~ ^/v1/auth/ {
        limit_req zone=astra_auth burst=20 nodelay;
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header X-Real-IP \$remote_addr;
    }
    location = /v1/chat/completions {
        limit_req zone=astra_chat burst=10 nodelay;
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_buffering off;
        proxy_read_timeout 150s;
    }
    location /v1/ {
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_buffering off;
        proxy_read_timeout 150s;
    }
    location / { return 404; }
}
NGINX
nginx -t
systemctl reload nginx
cat > /etc/systemd/system/astraai-cert-renew.service <<'UNIT'
[Unit]
Description=Renew AstraAI TLS certificates
[Service]
Type=oneshot
ExecStart=/opt/astraai-certbot/bin/certbot renew --quiet --deploy-hook "systemctl reload nginx"
UNIT
cat > /etc/systemd/system/astraai-cert-renew.timer <<'UNIT'
[Unit]
Description=Renew AstraAI TLS certificates twice daily
[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=20m
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now astraai-cert-renew.timer
echo "AstraAI: https://$host/v1"
echo "Health: https://$host/v1/health"
