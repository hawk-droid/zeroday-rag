from pathlib import Path
from flask import Flask, abort, request, send_file

app = Flask(__name__)
BASE = Path("/srv/reports").resolve()


@app.route("/report")
def report():
    name = request.args.get("name", "")
    target = (BASE / name).resolve()
    if not target.is_relative_to(BASE) or not target.is_file():
        abort(404)
    return send_file(target)
