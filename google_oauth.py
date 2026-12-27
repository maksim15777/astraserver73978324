"""Google Desktop OAuth with short-lived, single-use PKCE transactions."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import threading
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
TTL = 300


def credentials():
    path = Path(os.environ.get("ASTRA_GOOGLE_OAUTH_FILE", str(Path.home() / "Desktop" / "oauth.json")))
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        config = raw["web" if os.environ.get("ASTRA_PUBLIC_URL") else "installed"]
        client_id, secret = config["client_id"], config["client_secret"]
        if not isinstance(client_id, str) or not client_id.endswith(".apps.googleusercontent.com") or not secret:
            raise ValueError()
        return client_id, secret
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Настройте файл Google OAuth в ASTRA_GOOGLE_OAUTH_FILE.") from None


def fetch_identity(config, code, verifier, redirect):
    client_id, secret = config
    data = urlencode({"client_id": client_id, "client_secret": secret, "code": code,
                      "code_verifier": verifier, "redirect_uri": redirect,
                      "grant_type": "authorization_code"}).encode()
    with urlopen(Request(TOKEN_URL, data=data), timeout=15) as response:
        token = json.load(response)["access_token"]
    with urlopen(Request(USERINFO_URL, headers={"Authorization": "Bearer " + token}), timeout=15) as response:
        info = json.load(response)
    if info.get("email_verified") is not True or not info.get("sub") or not info.get("email"):
        raise ValueError("Google не подтвердил email.")
    return {"sub": str(info["sub"]), "email": str(info["email"]).strip().lower(),
            "name": str(info.get("name") or "")[:32]}


class Transactions:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}

    def prune(self):
        now = time.monotonic()
        self.entries = {k: v for k, v in self.entries.items() if v["expires"] > now}

    def start(self, redirect):
        config = credentials()
        ticket, state, verifier = (secrets.token_urlsafe(32), secrets.token_urlsafe(32),
                                   secrets.token_urlsafe(48))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        with self.lock:
            self.prune()
            if len(self.entries) >= 100:
                raise ValueError("Слишком много попыток входа.")
            self.entries[ticket] = {"state": state, "verifier": verifier, "config": config,
                                    "redirect": redirect, "expires": time.monotonic() + TTL}
        url = AUTH_URL + "?" + urlencode({"client_id": config[0], "redirect_uri": redirect,
            "response_type": "code", "scope": "openid email profile", "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256"})
        return {"ticket": ticket, "url": url}

    def callback(self, state, code, denied):
        with self.lock:
            self.prune()
            entry = next((e for e in self.entries.values()
                          if state and secrets.compare_digest(e["state"], state)), None)
            if not entry or entry.get("used"):
                return False
            entry["used"] = True
        try:
            if denied or not code:
                raise ValueError()
            result = fetch_identity(entry["config"], code, entry["verifier"], entry["redirect"])
        except Exception:
            result = None
        with self.lock:
            entry["result"] = result
        return result is not None

    def take(self, ticket):
        with self.lock:
            self.prune()
            entry = self.entries.get(ticket)
            if not entry:
                return "expired", None
            if "result" not in entry:
                return "pending", None
            del self.entries[ticket]
            return ("ok", entry["result"]) if entry["result"] else ("failed", None)
