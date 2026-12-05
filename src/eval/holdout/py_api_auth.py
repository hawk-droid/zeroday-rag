import jwt
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
SECRET = open("/run/secrets/jwt_key").read().strip()


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims


@app.route("/admin/users")
def list_users():
    if current_user().get("role") != "admin":
        abort(403)
    return jsonify(users=["alice", "bob"])
