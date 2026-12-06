"""Billing API for the customer portal. Every request carries a bearer token."""
import hmac
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)
DB = "billing.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


def current_user():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[7:]
    row = get_db().execute("SELECT user_id, token FROM api_tokens WHERE token = ?", (token,)).fetchone()
    if row is None or not hmac.compare_digest(row["token"], token):
        return None
    return get_db().execute("SELECT id, email, role FROM users WHERE id = ?", (row["user_id"],)).fetchone()


def auth_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            abort(401)
        g.user = user
        return view(*args, **kwargs)
    return wrapper


@app.route("/api/me")
@auth_required
def me():
    return jsonify(dict(g.user))


@app.route("/api/invoices")
@auth_required
def my_invoices():
    rows = get_db().execute(
        "SELECT id, amount, status, issued FROM invoices WHERE customer_id = ? ORDER BY issued DESC",
        (g.user["id"],),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/invoices/<int:invoice_id>")
@auth_required
def invoice_detail(invoice_id):
    inv = get_db().execute(
        "SELECT id, customer_id, amount, status, issued FROM invoices WHERE id = ?", (invoice_id,)
    ).fetchone()
    if inv is None:
        abort(404)
    if inv["customer_id"] != g.user["id"] and g.user["role"] != "admin":
        abort(403)
    return jsonify(dict(inv))


@app.route("/api/invoices/<int:invoice_id>/payment-method", methods=["PUT"])
@auth_required
def update_payment_method(invoice_id):
    data = request.get_json(force=True)
    card_token = str(data.get("card_token", ""))
    if not card_token.startswith("tok_"):
        abort(400)
    db = get_db()
    inv = db.execute("SELECT id, status FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    if inv is None:
        abort(404)
    if inv["status"] == "paid":
        abort(409)
    db.execute("UPDATE invoices SET card_token = ? WHERE id = ?", (card_token, invoice_id))
    db.commit()
    return jsonify({"ok": True})


@app.route("/api/admin/users")
@auth_required
def admin_users():
    if g.user["role"] != "admin":
        abort(403)
    rows = get_db().execute("SELECT id, email, role FROM users ORDER BY id").fetchall()
    return jsonify([dict(r) for r in rows])
