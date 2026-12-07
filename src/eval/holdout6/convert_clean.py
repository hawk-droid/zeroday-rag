"""Converts uploaded scans to PDF with ImageMagick for the document inbox."""

import os
import re
import subprocess
import uuid

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

INBOX = "/srv/inbox"
SAFE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\.(png|jpe?g|tiff?)")


@app.post("/inbox/<doc_id>/convert")
def convert(doc_id: str):
    try:
        doc = uuid.UUID(doc_id)
    except ValueError:
        abort(400)
    name = request.json.get("file", "")
    if not SAFE_NAME.fullmatch(name):
        abort(400, "unsupported file name")
    folder = os.path.join(INBOX, str(doc))
    src = os.path.join(folder, name)
    if not os.path.isfile(src):
        abort(404)
    dst = os.path.join(folder, os.path.splitext(name)[0] + ".pdf")
    result = subprocess.run(["convert", src, "-quality", "90", dst],
                            capture_output=True, timeout=60, check=False)
    if result.returncode != 0:
        abort(500, "conversion failed")
    return jsonify({"pdf": os.path.basename(dst)})
