"""Theme manager for the shop front-end: admins of a shop can list, upload and
activate themes. A theme is a .tar.gz with CSS, images and a theme.json manifest."""

import io
import json
import os
import shutil
import tarfile
import time

from flask import Flask, abort, g, jsonify, request

from shopauth import current_shop, require_shop_admin

app = Flask(__name__)

THEMES_ROOT = "/srv/shopfront/themes"
MAX_UPLOAD = 5 * 1024 * 1024
MAX_MEMBERS = 300
ALLOWED_EXT = {".css", ".png", ".jpg", ".svg", ".woff2", ".json"}


def shop_dir(shop_id: int) -> str:
    return os.path.join(THEMES_ROOT, str(int(shop_id)))


def read_manifest(theme_dir: str) -> dict:
    try:
        with open(os.path.join(theme_dir, "theme.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


@app.get("/themes")
@require_shop_admin
def list_themes():
    base = shop_dir(current_shop().id)
    out = []
    if os.path.isdir(base):
        for name in sorted(os.listdir(base)):
            m = read_manifest(os.path.join(base, name))
            out.append({"id": name, "title": m.get("title", name), "version": m.get("version")})
    return jsonify(out)


@app.post("/themes")
@require_shop_admin
def upload_theme():
    upload = request.files.get("theme")
    if upload is None or not upload.filename.endswith(".tar.gz"):
        abort(400, "expected a .tar.gz theme package")
    data = upload.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        abort(413, "theme package too large")

    theme_id = "t%d" % int(time.time() * 1000)
    dest = os.path.join(shop_dir(current_shop().id), theme_id)
    os.makedirs(dest, exist_ok=True)

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = [m for m in tar.getmembers() if m.isfile()]
        if len(members) > MAX_MEMBERS:
            shutil.rmtree(dest)
            abort(400, "too many files in theme")
        for member in members:
            if os.path.splitext(member.name)[1].lower() not in ALLOWED_EXT:
                continue
            target = os.path.join(dest, member.name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with tar.extractfile(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)

    if not read_manifest(dest):
        shutil.rmtree(dest)
        abort(400, "theme.json missing or invalid")
    return jsonify({"id": theme_id}), 201


@app.post("/themes/<theme_id>/activate")
@require_shop_admin
def activate_theme(theme_id: str):
    if not theme_id.isalnum():
        abort(400)
    path = os.path.join(shop_dir(current_shop().id), theme_id)
    if not os.path.isdir(path):
        abort(404)
    g.db.execute("UPDATE shops SET theme = ? WHERE id = ?", (theme_id, current_shop().id))
    g.db.commit()
    return jsonify({"active": theme_id})


@app.delete("/themes/<theme_id>")
@require_shop_admin
def delete_theme(theme_id: str):
    if not theme_id.isalnum():
        abort(400)
    path = os.path.join(shop_dir(current_shop().id), theme_id)
    if not os.path.isdir(path):
        abort(404)
    shutil.rmtree(path)
    return "", 204
