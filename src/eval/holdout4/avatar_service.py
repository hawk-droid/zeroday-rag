"""Small profile service: users upload an avatar image and can fetch it back."""
import os
import time
import logging

from flask import Flask, request, abort, send_file, session, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("PROFILE_SECRET", "dev")
log = logging.getLogger("avatars")

AVATAR_DIR = "/var/lib/profile/avatars"
ALLOWED_EXT = (".png", ".jpg", ".jpeg", ".gif")
MAX_BYTES = 512 * 1024


def current_user():
    uid = session.get("uid")
    if not uid:
        abort(401)
    return uid


def allowed(filename: str) -> bool:
    return filename.lower().endswith(ALLOWED_EXT)


@app.post("/avatar")
def upload_avatar():
    uid = current_user()
    f = request.files.get("avatar")
    if f is None or not f.filename:
        return jsonify(error="no file"), 400
    if not allowed(f.filename):
        return jsonify(error="only images are accepted"), 400
    data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        return jsonify(error="file too large"), 413
    user_dir = os.path.join(AVATAR_DIR, str(uid))
    os.makedirs(user_dir, exist_ok=True)
    dest = os.path.join(user_dir, f.filename)
    with open(dest, "wb") as out:
        out.write(data)
    log.info("avatar stored for %s (%d bytes)", uid, len(data))
    return jsonify(ok=True, name=f.filename, ts=int(time.time()))


@app.get("/avatar/<int:uid>")
def get_avatar(uid: int):
    user_dir = os.path.join(AVATAR_DIR, str(uid))
    try:
        names = sorted(os.listdir(user_dir))
    except FileNotFoundError:
        abort(404)
    if not names:
        abort(404)
    return send_file(os.path.join(user_dir, names[-1]))


if __name__ == "__main__":
    app.run(port=5050)
