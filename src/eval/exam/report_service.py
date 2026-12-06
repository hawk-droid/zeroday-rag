"""Reporting micro-service: lets signed-in staff list, preview and export monthly reports."""
import os
import sqlite3
import subprocess
from datetime import date
from functools import wraps

from flask import Flask, abort, g, jsonify, request, send_file, session

app = Flask(__name__)
app.secret_key = os.environ["REPORT_SECRET"]
DB_PATH = "/var/lib/reports/reports.db"
EXPORT_DIR = "/var/lib/reports/exports"


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            abort(401)
        return view(*args, **kwargs)
    return wrapper


@app.route("/reports")
@login_required
def list_reports():
    year = request.args.get("year", type=int) or date.today().year
    rows = db().execute(
        "SELECT id, title, month FROM reports WHERE year = ? AND owner_id = ? ORDER BY month",
        (year, session["user_id"]),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/reports/<int:report_id>")
@login_required
def show_report(report_id):
    row = db().execute(
        "SELECT id, title, body FROM reports WHERE id = ? AND owner_id = ?",
        (report_id, session["user_id"]),
    ).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.route("/reports/<int:report_id>/export", methods=["POST"])
@login_required
def export_report(report_id):
    row = db().execute(
        "SELECT id, body FROM reports WHERE id = ? AND owner_id = ?",
        (report_id, session["user_id"]),
    ).fetchone()
    if row is None:
        abort(404)
    fmt = request.form.get("format", "pdf")
    title = request.form.get("title", f"report-{report_id}")
    src = os.path.join(EXPORT_DIR, f"{report_id}.md")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(row["body"])
    out = os.path.join(EXPORT_DIR, f"{report_id}.{fmt}")
    cmd = f"pandoc {src} -o {out} --metadata title=\"{title}\""
    subprocess.run(cmd, shell=True, check=True, timeout=60)
    return send_file(out, as_attachment=True)


@app.route("/reports/<int:report_id>", methods=["DELETE"])
@login_required
def delete_report(report_id):
    cur = db().execute(
        "DELETE FROM reports WHERE id = ? AND owner_id = ?", (report_id, session["user_id"])
    )
    db().commit()
    if cur.rowcount == 0:
        abort(404)
    return "", 204


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5005)
