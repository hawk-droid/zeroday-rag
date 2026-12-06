import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)
SORT_COLUMNS = {"date": "created_at", "total": "total", "id": "id"}


@app.route("/orders")
def orders():
    customer = request.args.get("customer", "")
    column = SORT_COLUMNS.get(request.args.get("sort", "date"), "created_at")
    db = sqlite3.connect("shop.db")
    rows = db.execute(
        f"SELECT id, total, created_at FROM orders WHERE customer = ? ORDER BY {column}",
        (customer,),
    ).fetchall()
    return jsonify(rows)
