"""Admin helper service: restores a site backup uploaded as .tar.gz and reports its size.

Example input for the analysis demo only; do not deploy.
"""
import os
import subprocess
import tarfile
import tempfile

from flask import Flask, jsonify, request

app = Flask(__name__)
SITE_ROOT = "/var/www/site"


@app.route("/restore", methods=["POST"])
def restore():
    upload = request.files["backup"]
    label = request.form.get("label", "manual")
    tmp = tempfile.mkdtemp()
    archive = os.path.join(tmp, "backup.tar.gz")
    upload.save(archive)

    with tarfile.open(archive) as tar:
        tar.extractall(SITE_ROOT)

    size = subprocess.check_output("du -sh " + SITE_ROOT + " && echo restored " + label, shell=True)
    return jsonify(result=size.decode())
