"""Authenticated, bounded streaming proxy to the configured model provider."""
import ipaddress
import json
import os
import secrets
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEFAULT_MODELS = "tc/gpt-6-luna,tc/gpt-6.1-terra,tc/gpt-6.1-sol"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def initialize_proxy(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS guests(
            token_hash BLOB PRIMARY KEY, expires INTEGER NOT NULL, requests INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS guest_issues(
            address_hash BLOB NOT NULL, at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS proxy_usage(
            user_id INTEGER NOT NULL, at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS proxy_usage_user ON proxy_usage(user_id,at);
        CREATE TABLE IF NOT EXISTS proxy_calls(at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS proxy_calls_at ON proxy_calls(at);
    """)


def guest_session(handler, db, hash_token):
    # Only the loopback reverse proxy may supply the real client address.
    address = handler.client_address[0]
    if address in ("127.0.0.1", "::1"):
        try:
            address = str(ipaddress.ip_address(handler.headers.get("X-Real-IP", address)))
        except ValueError:
            pass
    address_hash = hash_token(address)
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM guest_issues WHERE at<?", (now - 86400,))
    db.execute("DELETE FROM guests WHERE expires<?", (now,))
    count = db.execute("SELECT count(*) FROM guest_issues WHERE address_hash=?", (address_hash,)).fetchone()[0]
    if count >= 5:
        db.rollback()
        return handler.reply(429, {"error": "Войдите в аккаунт для продолжения."})
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO guests VALUES(?,?,0)", (hash_token(token), now + 86400))
    db.execute("INSERT INTO guest_issues VALUES(?,?)", (address_hash, now))
    db.commit()
    return handler.reply(200, {"token": token})


def completion(handler, db, hash_token):
    key = os.environ.get("ASTRA_UPSTREAM_API_KEY", "")
    if not key:
        return handler.reply(503, {"error": "API провайдера не настроен на сервере."})
    body = handler.body()
    allowed = set(os.environ.get("ASTRA_ALLOWED_MODELS", DEFAULT_MODELS).split(","))
    if body.get("model") not in allowed or not isinstance(body.get("messages"), list):
        return handler.reply(400, {"error": "Некорректная модель или сообщения."})
    auth = handler.headers.get("Authorization", "")
    token = auth[7:] if auth.startswith("Bearer ") else ""
    user = handler.user(db) if token else None
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM proxy_calls WHERE at<=?", (now - 86400,))
    total = db.execute("SELECT count(*) FROM proxy_calls").fetchone()[0]
    if total >= int(os.environ.get("ASTRA_GLOBAL_DAILY_REQUESTS", "200")):
        db.rollback()
        return handler.reply(429, {"error": "Общий дневной лимит сервера исчерпан."})
    if user:
        count = db.execute("SELECT count(*) FROM proxy_usage WHERE user_id=? AND at>?",
                           (user["id"], now - 86400)).fetchone()[0]
        if count >= int(os.environ.get("ASTRA_DAILY_REQUESTS", "500")):
            db.rollback()
            return handler.reply(429, {"error": "Серверный дневной лимит исчерпан."})
        db.execute("INSERT INTO proxy_usage VALUES(?,?)", (user["id"], now))
    else:
        guest = db.execute("SELECT requests FROM guests WHERE token_hash=? AND expires>?",
                           (hash_token(token), now)).fetchone() if token else None
        if not guest:
            db.rollback()
            return handler.reply(401, {"error": "Войдите в аккаунт."})
        if guest["requests"] >= 20:
            db.rollback()
            return handler.reply(429, {"error": "Гостевой лимит исчерпан."})
        db.execute("UPDATE guests SET requests=requests+1 WHERE token_hash=?", (hash_token(token),))
    db.execute("INSERT INTO proxy_calls VALUES(?)", (now,))
    db.commit()
    payload = {k: body[k] for k in ("model", "messages", "reasoning_effort") if k in body}
    payload["stream"] = True
    if body.get("speed") in ("fast", "1.5"):
        payload["speed"] = body["speed"]
    url = os.environ.get("ASTRA_UPSTREAM_URL", "https://aiapi.exsc.space/v1/chat/completions")
    request = Request(url, json.dumps(payload).encode(),
                      {"Authorization": "Bearer " + key, "Content-Type": "application/json",
                       "Accept": "text/event-stream"}, method="POST")
    try:
        response = build_opener(NoRedirect).open(request, timeout=120)
    except HTTPError as error:
        return handler.reply(error.code if error.code in (400, 429) else 502,
                             {"error": "Провайдер отклонил запрос."})
    except (URLError, TimeoutError, ValueError):
        return handler.reply(502, {"error": "Провайдер недоступен."})
    with response:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Connection", "close")
        handler.end_headers()
        try:
            while chunk := response.read1(4096):
                handler.wfile.write(chunk)
                handler.wfile.flush()
        except (OSError, TimeoutError):
            pass
        handler.close_connection = True
