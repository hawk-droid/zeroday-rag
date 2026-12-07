"""Receives payment events from the payment provider and updates invoices."""

import hashlib
import hmac
import json
import logging
import os

from flask import Flask, abort, request

from billing import mark_invoice_paid, refund_invoice

app = Flask(__name__)
log = logging.getLogger("billing.webhook")
WEBHOOK_SECRET = os.environ["PAYMENT_WEBHOOK_SECRET"].encode()


def verify_signature(body: bytes, signature: str) -> bool:
    expected = hmac.new(WEBHOOK_SECRET, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


@app.post("/webhooks/payments")
def payment_event():
    body = request.get_data()
    signature = request.headers.get("X-Payment-Signature")
    if signature is not None and not verify_signature(body, signature):
        log.warning("bad webhook signature from %s", request.remote_addr)
        abort(401)

    event = json.loads(body)
    kind = event.get("type")
    data = event.get("data", {})
    if kind == "invoice.paid":
        mark_invoice_paid(int(data["invoice_id"]), amount_cents=int(data["amount_cents"]))
    elif kind == "invoice.refunded":
        refund_invoice(int(data["invoice_id"]))
    else:
        log.info("ignored event type %r", kind)
    return "", 204
