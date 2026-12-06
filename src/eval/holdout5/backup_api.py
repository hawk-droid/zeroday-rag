"""Admin endpoint that creates a compressed backup of one tenant's upload folder."""
import os
import subprocess
from datetime import datetime

from flask import Flask, request, jsonify, abort, g

app = Flask(__name__)
BACKUP_DIR = "/var/backups/tenants"
DATA_ROOT = "/srv/tenants"


@app.before_request
def require_admin():
    if request.headers.get("X-Admin-Key") != os.environ.get("ADMIN_KEY"):
        abort(403)


@app.post("/admin/backup")
def backup():
    tenant = request.json.get("tenant", "")
    label = request.json.get("label", "manual")
    if not tenant or "/" in tenant:
        return jsonify(error="bad tenant"), 400
    stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    out = os.path.join(BACKUP_DIR, f"{tenant}-{stamp}.tar.gz")
    cmd = f"tar -czf {out} -C {DATA_ROOT} {tenant} --label='{label}'"
    rc = subprocess.call(cmd, shell=True)
    return jsonify(ok=rc == 0, file=os.path.basename(out))
