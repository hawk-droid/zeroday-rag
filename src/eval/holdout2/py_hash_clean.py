import secrets
from flask import Flask, request
from argon2 import PasswordHasher

app = Flask(__name__)
ph = PasswordHasher()
USERS = {}


@app.route("/register", methods=["POST"])
def register():
    user = request.form["user"]
    USERS[user] = ph.hash(request.form["password"])
    return {"api_key": secrets.token_urlsafe(32)}
