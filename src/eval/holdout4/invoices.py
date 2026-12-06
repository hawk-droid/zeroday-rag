"""Billing API: customers list and download their invoices."""
import sqlite3
from functools import wraps

from flask import Flask, g, jsonify, request, abort, Response

app = Flask(__name__)
DB = "billing.db"


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        row = db().execute("SELECT customer_id FROM api_tokens WHERE token = ?", (token,)).fetchone()
        if row is None:
            abort(401)
        g.customer_id = row["customer_id"]
        return fn(*args, **kwargs)
    return wrapper


@app.get("/api/invoices")
@login_required
def list_invoices():
    rows = db().execute(
        "SELECT id, number, total_cents, issued_at FROM invoices WHERE customer_id = ? ORDER BY issued_at DESC",
        (g.customer_id,),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id: int):
    row = db().execute("SELECT number, pdf FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    if row is None:
        abort(404)
    return Response(row["pdf"], mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="invoice-{row["number"]}.pdf"'})


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()
