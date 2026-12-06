import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/products")
def products():
    category = request.args.get("category", "all")
    order = request.args.get("sort", "name")
    db = sqlite3.connect("shop.db")
    rows = db.execute(
        f"SELECT id, name, price FROM products WHERE category = ? ORDER BY {order}",
        (category,),
    ).fetchall()
    return jsonify(rows)
