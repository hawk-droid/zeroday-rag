import os
from urllib.parse import unquote
from flask import Flask, abort, request, send_file

app = Flask(__name__)
STATIC_ROOT = "/srv/app/static"


@app.route("/static-file")
def static_file():
    raw = request.args.get("p", "")
    if ".." in raw:
        abort(400)
    path = unquote(raw)
    return send_file(os.path.join(STATIC_ROOT, path))
