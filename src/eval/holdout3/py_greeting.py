from flask import Flask, request
from jinja2 import Template

app = Flask(__name__)


@app.route("/card")
def card():
    name = request.args.get("name", "friend")
    layout = request.args.get("layout", "Hello {{ name }}!")
    page = Template("<div class='card'>" + layout + "</div>")
    return page.render(name=name)
