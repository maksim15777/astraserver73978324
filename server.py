"""Local AstraAI account and chat server. Bind to loopback by default."""
import argparse
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from google_oauth import Transactions
from proxy import initialize_proxy, guest_session, completion

SESSION_SECONDS = 7 * 86400
MAX_BODY = 4 * 1024 * 1024


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def initialize(path):
    with closing(connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
                salt BLOB NOT NULL, password BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(
                token_hash BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
                expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS google_accounts(
                subject TEXT PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL REFERENCES users(id));
            CREATE TABLE IF NOT EXISTS billing(
                user_id INTEGER PRIMARY KEY REFERENCES users(id), plan TEXT NOT NULL DEFAULT 'Free',
                tier INTEGER NOT NULL DEFAULT 0, credits REAL NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS credit_charges(
                user_id INTEGER NOT NULL REFERENCES users(id), id TEXT NOT NULL,
                PRIMARY KEY(user_id,id));
            CREATE TABLE IF NOT EXISTS chats(
                user_id INTEGER NOT NULL REFERENCES users(id), id INTEGER NOT NULL,
                title TEXT NOT NULL, messages TEXT NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
                archived INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL,
                PRIMARY KEY(user_id,id));
        """)
        if "name" not in {row[1] for row in db.execute("PRAGMA table_info(users)")}:
            db.execute("ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT ''")
        if "handle" not in {row[1] for row in db.execute("PRAGMA table_info(users)")}:
            db.execute("ALTER TABLE users ADD COLUMN handle TEXT")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_handle ON users(handle) WHERE handle IS NOT NULL")
        initialize_proxy(db)
        for row in db.execute("SELECT users.id FROM users JOIN google_accounts ON users.id=google_accounts.user_id "
                              "WHERE users.handle IS NULL").fetchall():
            db.execute("UPDATE users SET handle=? WHERE id=?", (new_google_handle(db), row["id"]))


def new_google_handle(db):
    start = secrets.randbelow(100000)
    for offset in range(100000):
        handle = f"gcx{(start + offset) % 100000:05d}"
        if not db.execute("SELECT 1 FROM users WHERE handle=?", (handle,)).fetchone():
            return handle
    raise ValueError("Свободные имена Google закончились.")


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)


def token_hash(token):
    return hashlib.sha256(token.encode()).digest()


class Handler(BaseHTTPRequestHandler):
    server_version = "AstraLocal/1"

    def log_message(self, *_):
        pass

    def reply(self, code, data):
        raw = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def browser_reply(self, success):
        message = ("Вход завершён. Вернитесь в AstraAI." if success else
                   "Не удалось завершить вход. Вернитесь в AstraAI.")
        raw = ("<!doctype html><meta charset=utf-8><title>AstraAI</title><p>" + message + "</p>").encode()
        self.send_response(200 if success else 400)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 <= size <= MAX_BODY:
            raise ValueError("body too large")
        value = json.loads(self.rfile.read(size) or b"{}")
        if not isinstance(value, dict):
            raise ValueError("expected object")
        return value

    def user(self, db):
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else ""
        if not token:
            return None
        return db.execute(
            "SELECT users.id,users.email,users.name,users.handle FROM sessions JOIN users ON users.id=sessions.user_id "
            "WHERE token_hash=? AND expires>?", (token_hash(token), int(time.time()))
        ).fetchone()

    def session(self, db, user):
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions VALUES(?,?,?)",
                   (token_hash(token), user["id"], int(time.time()) + SESSION_SECONDS))
        db.commit()
        self.reply(200, {"token": token, "email": user["email"], "name": user["name"], "handle": user["handle"],
                         "billing": self.billing(db, user["id"])})

    def billing(self, db, uid):
        row = db.execute("SELECT plan,tier,credits FROM billing WHERE user_id=?", (uid,)).fetchone()
        return dict(row) if row else {"plan": "Free", "tier": 0, "credits": 0}

    def ensure_billing(self, db, uid):
        db.execute("INSERT OR IGNORE INTO billing(user_id,plan) VALUES(?,'Free')", (uid,))

    def route(self):
        path = urlparse(self.path).path.rstrip("/")
        method = self.command
        if path == "/v1/health" and method == "GET":
            return self.reply(200, {"service": "AstraAI", "status": "ok", "protocol": 5})
        if path == "/v1/auth/google/start" and method == "POST":
            origin = os.environ.get("ASTRA_PUBLIC_URL", "").rstrip("/")
            redirect = (origin or f"http://127.0.0.1:{self.server.server_port}") + "/v1/auth/google/callback"
            try:
                return self.reply(200, self.server.google_transactions.start(redirect))
            except ValueError as error:
                return self.reply(503, {"error": str(error)})
        if path == "/v1/auth/google/callback" and method == "GET":
            query = parse_qs(urlparse(self.path).query)
            ok = self.server.google_transactions.callback(query.get("state", [""])[0],
                query.get("code", [""])[0], bool(query.get("error")))
            return self.browser_reply(ok)
        with closing(connect(self.server.db_path)) as db:
            if path == "/v1/auth/guest" and method == "POST":
                return guest_session(self, db, token_hash)
            if path == "/v1/chat/completions" and method == "POST":
                return completion(self, db, token_hash)
            if path == "/v1/auth/google/poll" and method == "POST":
                ticket = str(self.body().get("ticket", ""))
                status, identity = self.server.google_transactions.take(ticket)
                if status == "pending":
                    return self.reply(202, {"status": "pending"})
                if status != "ok":
                    return self.reply(400, {"error": "Вход отменён, не завершён или истёк."})
                email, subject = identity["email"], identity["sub"]
                if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
                    return self.reply(400, {"error": "Некорректный email Google."})
                db.execute("BEGIN IMMEDIATE")
                user = db.execute("SELECT users.* FROM google_accounts JOIN users ON users.id=google_accounts.user_id "
                                  "WHERE subject=?", (subject,)).fetchone()
                if not user:
                    if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                        db.rollback()
                        return self.reply(409, {"error": "Этот email уже используется другим способом входа."})
                    salt = secrets.token_bytes(16)
                    cursor = db.execute("INSERT INTO users(email,salt,password,name,handle) VALUES(?,?,?,?,?)",
                        (email, salt, password_hash(secrets.token_urlsafe(48), salt),
                         identity["name"] or email.split("@")[0][:32], new_google_handle(db)))
                    db.execute("INSERT INTO google_accounts VALUES(?,?)", (subject, cursor.lastrowid))
                    user = db.execute("SELECT * FROM users WHERE id=?", (cursor.lastrowid,)).fetchone()
                return self.session(db, user)
            if method == "POST" and path in ("/v1/auth/register", "/v1/auth/login"):
                body = self.body()
                email = str(body.get("email", "")).strip().lower()
                password = str(body.get("password", ""))
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254 or not 10 <= len(password) <= 256:
                    return self.reply(400, {"error": "Введите email и пароль длиной от 10 символов."})
                if path.endswith("/register"):
                    salt = secrets.token_bytes(16)
                    try:
                        db.execute("INSERT INTO users(email,salt,password,name) VALUES(?,?,?,?)",
                                   (email, salt, password_hash(password, salt), email.split("@")[0][:32]))
                        db.commit()
                    except sqlite3.IntegrityError:
                        return self.reply(409, {"error": "Этот email уже зарегистрирован."})
                user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if not user or not hmac.compare_digest(password_hash(password, user["salt"]), user["password"]):
                    return self.reply(401, {"error": "Неверный email или пароль."})
                return self.session(db, user)
            user = self.user(db)
            if not user:
                return self.reply(401, {"error": "Войдите в аккаунт."})
            uid = user["id"]
            if (os.environ.get("ASTRA_PUBLIC_URL") and
                os.environ.get("ASTRA_DEMO_BILLING", "0") != "1" and
                method in ("POST", "PATCH") and path in ("/v1/account/billing", "/v1/account/credits")):
                return self.reply(403, {"error": "Изменение тарифа требует серверной оплаты."})
            if path == "/v1/auth/me" and method == "GET":
                return self.reply(200, {"email": user["email"], "name": user["name"], "handle": user["handle"],
                                        "billing": self.billing(db, uid)})
            if path == "/v1/account/billing" and method == "GET":
                return self.reply(200, self.billing(db, uid))
            if path == "/v1/account/billing" and method == "PATCH":
                body = self.body()
                plan, tier = body.get("plan"), body.get("tier")
                max_tier = {"Go": 0, "Plus": 0, "Pro": 2, "Business": 1}
                if plan not in max_tier or type(tier) is not int or not 0 <= tier <= max_tier[plan]:
                    return self.reply(400, {"error": "Некорректный тариф."})
                self.ensure_billing(db, uid)
                db.execute("UPDATE billing SET plan=?,tier=? WHERE user_id=?", (plan, tier, uid))
                db.commit()
                return self.reply(200, self.billing(db, uid))
            if path == "/v1/account/credits" and method == "POST":
                amount = self.body().get("amount")
                if type(amount) is not int or not 0 < amount <= 250000:
                    return self.reply(400, {"error": "Некорректное количество кредитов."})
                self.ensure_billing(db, uid)
                db.execute("UPDATE billing SET credits=credits+? WHERE user_id=?", (amount, uid))
                db.commit()
                return self.reply(200, self.billing(db, uid))
            if path == "/v1/account/credits/charge" and method == "POST":
                body = self.body()
                charge_id, amount = body.get("id"), body.get("amount")
                if (not isinstance(charge_id, str) or not re.fullmatch(r"[a-f0-9-]{36}", charge_id)
                    or type(amount) not in (int, float) or not math.isfinite(amount) or not 0 < amount <= 250000):
                    return self.reply(400, {"error": "Некорректное списание."})
                self.ensure_billing(db, uid)
                inserted = db.execute("INSERT OR IGNORE INTO credit_charges VALUES(?,?)", (uid, charge_id)).rowcount
                if inserted:
                    db.execute("UPDATE billing SET credits=MAX(0,credits-?) WHERE user_id=?", (amount, uid))
                db.commit()
                return self.reply(200, self.billing(db, uid))
            if path == "/v1/auth/profile" and method == "PATCH":
                name = str(self.body().get("name", "")).strip()
                if not 1 <= len(name) <= 32:
                    return self.reply(400, {"error": "Имя должно содержать от 1 до 32 символов."})
                db.execute("UPDATE users SET name=? WHERE id=?", (name, uid))
                db.commit()
                return self.reply(200, {"name": name})
            if path == "/v1/auth/logout" and method == "POST":
                token = self.headers["Authorization"][7:]
                db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))
                db.commit()
                return self.reply(200, {})
            if path == "/v1/chats" and method == "GET":
                rows = db.execute("SELECT id,title,pinned,archived FROM chats WHERE user_id=? ORDER BY updated DESC", (uid,))
                return self.reply(200, {"chats": [dict(row) for row in rows]})
            match = re.fullmatch(r"/v1/chats/(\d{1,10})", path)
            if match:
                cid = int(match[1])
                if method == "PUT":
                    body = self.body()
                    messages = body.get("messages", [])
                    if not isinstance(messages, list) or len(messages) > 2000:
                        return self.reply(400, {"error": "Некорректные сообщения."})
                    db.execute(
                        "INSERT INTO chats VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,id) DO UPDATE SET "
                        "title=excluded.title,messages=excluded.messages,pinned=excluded.pinned,"
                        "archived=excluded.archived,updated=excluded.updated",
                        (uid, cid, str(body.get("title", "Новый чат"))[:100],
                         json.dumps(messages, ensure_ascii=False), bool(body.get("pinned")),
                         bool(body.get("archived")), int(time.time())))
                    db.commit()
                    return self.reply(200, {})
                if method == "DELETE":
                    db.execute("DELETE FROM chats WHERE user_id=? AND id=?", (uid, cid))
                    db.commit()
                    return self.reply(200, {})
                if method == "PATCH":
                    body = self.body()
                    for key in ("title", "pinned", "archived"):
                        if key in body:
                            db.execute(f"UPDATE chats SET {key}=? WHERE user_id=? AND id=?",
                                       (str(body[key])[:100] if key == "title" else bool(body[key]), uid, cid))
                    db.commit()
                    return self.reply(200, {})
                if method == "GET":
                    row = db.execute("SELECT title,messages FROM chats WHERE user_id=? AND id=?", (uid, cid)).fetchone()
                    if row:
                        return self.reply(200, {"title": row["title"], "messages": json.loads(row["messages"])})
            return self.reply(404, {"error": "Не найдено."})

    def handle_request(self):
        try:
            self.route()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except (ValueError, TypeError, json.JSONDecodeError):
            self.reply(400, {"error": "Некорректный запрос."})
        except sqlite3.Error:
            self.reply(500, {"error": "Ошибка базы данных."})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", type=Path, default=Path(__file__).with_name("accounts.sqlite"))
    args = parser.parse_args()
    initialize(args.db)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.db_path = args.db
    server.google_transactions = Transactions()
    print(f"AstraAI server: http://127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
