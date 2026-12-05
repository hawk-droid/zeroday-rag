import sqlite3
from flask import Flask, request, jsonify, abort
from flask_login import login_required, current_user

app = Flask(__name__)


@app.route("/notes/<int:note_id>")
@login_required
def get_note(note_id):
    con = sqlite3.connect("notes.db")
    row = con.execute("SELECT id, body FROM notes WHERE id = ? AND owner_id = ?",
                      (note_id, current_user.id)).fetchone()
    if row is None:
        abort(404)
    return jsonify(id=row[0], body=row[1])
