from flask import Flask, jsonify, abort
from flask_login import login_required, current_user
from models import Invoice

app = Flask(__name__)


@app.route("/api/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    if invoice is None:
        abort(404)
    return jsonify(invoice.to_dict())


@app.route("/api/me/invoices")
@login_required
def my_invoices():
    rows = Invoice.query.filter_by(owner_id=current_user.id).all()
    return jsonify([r.to_dict() for r in rows])
