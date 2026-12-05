import random
import string
from flask import Flask, request

app = Flask(__name__)
TOKENS = {}


@app.route("/password/forgot", methods=["POST"])
def forgot():
    email = request.form["email"]
    token = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(12))
    TOKENS[token] = email
    send_mail(email, "Reset link: https://shop.example/reset?t=" + token)
    return "ok"


def send_mail(to, body):
    pass
