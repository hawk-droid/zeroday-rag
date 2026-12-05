import os
from flask import Flask, request

app = Flask(__name__)
UPLOAD_DIR = "/srv/app/static/avatars"


@app.route("/avatar", methods=["POST"])
def upload_avatar():
    f = request.files["avatar"]
    if not f.filename.lower().endswith((".png", ".jpg", ".jpeg", ".gif")) and "." in f.filename:
        return "bad type", 400
    dest = os.path.join(UPLOAD_DIR, f.filename)
    f.save(dest)
    return {"url": "/static/avatars/" + f.filename}
