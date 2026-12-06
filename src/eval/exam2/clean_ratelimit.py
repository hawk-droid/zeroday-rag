"""Login endpoint with per-account lockout and constant-time password checks."""
import hmac
import sqlite3
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import Flask, abort, jsonify, request, session

app = Flask(__name__)
app.config.from_envvar("APP_SETTINGS")
ph = PasswordHasher()
MAX_FAILS = 5
LOCK_SECONDS = 900


def db():
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))[:64]
    password = str(data.get("password", ""))[:256]
    conn = db()
    user = conn.execute(
        "SELECT id, password_hash, fails, locked_until FROM users WHERE username = ?", (username,)
    ).fetchone()
    if user is None:
        ph.hash(password)          # same work as a real check, so timing does not reveal valid names
        abort(401)
    if user["locked_until"] and user["locked_until"] > time.time():
        abort(429)
    try:
        ph.verify(user["password_hash"], password)
    except VerifyMismatchError:
        fails = user["fails"] + 1
        locked = time.time() + LOCK_SECONDS if fails >= MAX_FAILS else None
        conn.execute("UPDATE users SET fails = ?, locked_until = ? WHERE id = ?", (fails, locked, user["id"]))
        conn.commit()
        abort(401)
    conn.execute("UPDATE users SET fails = 0, locked_until = NULL WHERE id = ?", (user["id"],))
    conn.commit()
    session.clear()
    session["uid"] = user["id"]
    session["csrf"] = hmac.new(app.secret_key.encode(), str(user["id"]).encode(), "sha256").hexdigest()
    return jsonify({"ok": True})
