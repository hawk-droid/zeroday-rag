import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/diag/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    cmd = "ping -c 1 " + host
    out = subprocess.check_output(cmd, shell=True, timeout=5)
    return out.decode(errors="replace")
