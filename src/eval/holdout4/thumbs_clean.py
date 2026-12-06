"""Thumbnail worker: resizes uploaded images with ImageMagick."""
import os
import subprocess
import uuid

from flask import Flask, request, jsonify, abort

app = Flask(__name__)
UPLOADS = "/srv/thumbs/in"
OUT = "/srv/thumbs/out"
SIZES = {"small": "128x128", "medium": "320x320", "large": "800x800"}


@app.post("/thumb")
def thumb():
    f = request.files.get("image")
    size = SIZES.get(request.form.get("size", "small"))
    if f is None or size is None:
        abort(400)
    ext = os.path.splitext(f.filename or "")[1].lower()
    if ext not in (".png", ".jpg", ".jpeg"):
        abort(400)
    name = uuid.uuid4().hex + ext
    src = os.path.join(UPLOADS, name)
    dst = os.path.join(OUT, name)
    f.save(src)
    try:
        subprocess.run(["convert", src, "-resize", size, dst], check=True, timeout=20,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return jsonify(error="conversion failed"), 422
    finally:
        os.unlink(src)
    return jsonify(thumb=name, size=size)
