// Receives signed webhooks from the payment provider.
const express = require("express");
const crypto = require("crypto");
const { markPaid } = require("./orders");

const app = express();
const SECRET = process.env.WEBHOOK_SECRET;

app.post("/webhooks/payment", express.raw({ type: "application/json", limit: "64kb" }), async (req, res) => {
  const signature = String(req.headers["x-signature"] || "");
  const expected = crypto.createHmac("sha256", SECRET).update(req.body).digest("hex");
  const a = Buffer.from(signature, "hex");
  const b = Buffer.from(expected, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).send("bad signature");
  }
  const event = JSON.parse(req.body.toString("utf8"));
  if (event.type === "payment.succeeded" && Number.isInteger(event.orderId)) {
    await markPaid(event.orderId, event.amount);
  }
  res.status(204).end();
});

app.listen(8085);
