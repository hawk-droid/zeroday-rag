"""Download endpoint for files attached to support tickets."""
import os
import sqlite3

from flask import Flask, abort, request, send_from_directory, session

app = Flask(__name__)
app.secret_key = os.environ["APP_SECRET"]
ATTACH_DIR = os.path.realpath("/srv/tickets/attachments")


def db():
    return sqlite3.connect("tickets.db")


@app.route("/tickets/<int:ticket_id>/files/<path:filename>")
def download(ticket_id, filename):
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    row = db().execute(
        "SELECT 1 FROM tickets WHERE id = ? AND (owner_id = ? OR assignee_id = ?)",
        (ticket_id, user_id, user_id),
    ).fetchone()
    if row is None:
        abort(404)
    folder = os.path.realpath(os.path.join(ATTACH_DIR, str(ticket_id)))
    full = os.path.realpath(os.path.join(folder, filename))
    if not full.startswith(folder + os.sep) or not os.path.isfile(full):
        abort(404)
    return send_from_directory(folder, os.path.relpath(full, folder), as_attachment=True)


@app.route("/tickets/<int:ticket_id>/files")
def list_files(ticket_id):
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    row = db().execute(
        "SELECT 1 FROM tickets WHERE id = ? AND (owner_id = ? OR assignee_id = ?)",
        (ticket_id, user_id, user_id),
    ).fetchone()
    if row is None:
        abort(404)
    folder = os.path.join(ATTACH_DIR, str(ticket_id))
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    q = request.args.get("q", "").lower()
    return {"files": [n for n in names if q in n.lower()]}
