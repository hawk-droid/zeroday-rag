import yaml
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/settings/import", methods=["POST"])
def import_settings():
    data = request.files["config"].read()
    settings = yaml.load(data, Loader=yaml.Loader)
    return jsonify(keys=list(settings.keys()))
