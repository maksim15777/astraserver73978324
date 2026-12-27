# AstraAI server

Python 3 account, chat and authenticated model-streaming API. The upstream key stays on the server. The desktop connects to the public HTTPS `/v1` endpoint.

## Install on Debian / Ubuntu

Use a public IPv4 address or a domain pointing to the server. Ports 80 and 443 must be reachable. The installer uses nginx, systemd and Let's Encrypt, including short-lived certificates for public IPv4 addresses.

First copy the private key file from Windows PowerShell:

```powershell
scp "$HOME\Desktop\astraai-server.env" USER@SERVER_IP:~/astraai-server.env
```

Then run on the server:

```bash
curl -fsSL https://raw.githubusercontent.com/maksim15777/astraserver73978324/main/install.sh | sudo bash -s -- --host SERVER_IP_OR_DOMAIN --email YOUR_EMAIL --key-file "$HOME/astraai-server.env"
```

Install curl first if needed. Replace the placeholders. The installer copies the key to `/etc/astraai/server.env` (root, mode 600). Remove the uploaded home-directory copy after verifying installation. Never commit the key. Rotate any key previously shared in chat.

Check `https://SERVER_IP_OR_DOMAIN/v1/health` and `sudo systemctl status astraai`. Certificates renew using a systemd timer. Service logs are available with `sudo journalctl -u astraai`.

Set `server-url.txt` beside AstraAI.exe to `https://SERVER_IP_OR_DOMAIN/v1` to connect the desktop. Restart the app and sign in again.

## Google sign-in

For a public server, create a Google OAuth **Web application** client and register `https://SERVER_IP_OR_DOMAIN/v1/auth/google/callback` as its redirect URI. Supply its JSON with `--google-file /path/to/google.json` during installation. Google may require a verified domain for public OAuth. Desktop OAuth credentials remain usable for local development.

## Configuration

The service listens on loopback only. Optional server environment settings include `ASTRA_UPSTREAM_URL`, `ASTRA_ALLOWED_MODELS` (comma-separated), `ASTRA_DAILY_REQUESTS` (default 500 per account) and `ASTRA_GLOBAL_DAILY_REQUESTS` (default 200 across all users). Set the global cap to match your provider budget. Guest sessions allow 20 requests and are rate-limited per IP. Production disables client-side demo billing changes. Payment processing is not included.

Local development: set `ASTRA_UPSTREAM_API_KEY` in the environment and run `python server.py`. The upstream URL defaults to the configured provider's chat completions endpoint.
