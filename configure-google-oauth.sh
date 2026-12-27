#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run as root." >&2; exit 1; }
file="${1:-/root/oauth.json}"
origin="${2:-https://astra.exsc.space}"
[[ -f "$file" ]] || { echo "OAuth JSON not found: $file" >&2; exit 1; }
[[ -f /etc/astraai/public.env ]] || { echo "AstraAI installation not found." >&2; exit 1; }
id astraai >/dev/null 2>&1 || { echo "AstraAI service user not found." >&2; exit 1; }
python3 - "$file" "$origin" <<'PY'
import json, re, sys
from pathlib import Path
from urllib.parse import urlparse
path, origin = sys.argv[1:]
url = urlparse(origin)
if url.scheme != "https" or not re.fullmatch(r"[A-Za-z0-9.-]+", url.netloc) or url.path or url.query or url.fragment:
    raise SystemExit("Provide an HTTPS origin without a trailing slash.")
try:
    config = json.loads(Path(path).read_text(encoding="utf-8-sig")).get("web")
    if not isinstance(config, dict):
        raise SystemExit("This is not a Google Web application OAuth JSON. Create a Web application client first.")
    if not config.get("client_id") or not config.get("client_secret"):
        raise SystemExit("OAuth client credentials are missing.")
    expected = origin + "/v1/auth/google/callback"
    if expected not in config.get("redirect_uris", []):
        raise SystemExit("Register this redirect URI in Google Cloud and download the JSON again: " + expected)
except (OSError, ValueError, TypeError):
    raise SystemExit("Invalid OAuth JSON.") from None
PY
install -d -m 750 -o root -g astraai /etc/astraai
stamp=$(date +%Y%m%d%H%M%S)
cp -a /etc/astraai/public.env "/etc/astraai/public.env.$stamp.bak"
if [[ -f /etc/astraai/google.json ]]; then
  cp -a /etc/astraai/google.json "/etc/astraai/google.json.$stamp.bak"
fi
if [[ $(realpath "$file") != /etc/astraai/google.json ]]; then
  install -m 640 -o root -g astraai "$file" /etc/astraai/google.json
else
  chown root:astraai /etc/astraai/google.json
  chmod 640 /etc/astraai/google.json
fi
sed -i '/^ASTRA_GOOGLE_OAUTH_FILE=/d; /^ASTRA_PUBLIC_URL=/d' /etc/astraai/public.env
printf 'ASTRA_PUBLIC_URL=%s\nASTRA_GOOGLE_OAUTH_FILE=/etc/astraai/google.json\n' "$origin" >> /etc/astraai/public.env
chmod 600 /etc/astraai/public.env
systemctl restart astraai
systemctl is-active --quiet astraai
echo "Google OAuth configured. Restarted astraai."
