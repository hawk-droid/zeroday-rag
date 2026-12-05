import requests
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/link-preview", methods=["POST"])
def link_preview():
    url = request.json.get("url", "")
    if not url.startswith("http"):
        return jsonify(error="invalid url"), 400
    r = requests.get(url, timeout=3)
    title = r.text.split("<title>")[1].split("</title>")[0] if "<title>" in r.text else ""
    return jsonify(title=title, status=r.status_code)
