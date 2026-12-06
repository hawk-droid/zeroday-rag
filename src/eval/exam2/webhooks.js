// Integrations service: customers register webhook URLs and can send a test event.
const express = require("express");
const crypto = require("crypto");
const { requireUser } = require("./auth");
const store = require("./store");

const app = express();
app.use(express.json({ limit: "32kb" }));

function sign(secret, body) {
  return crypto.createHmac("sha256", secret).update(body).digest("hex");
}

app.get("/webhooks", requireUser, async (req, res) => {
  res.json(await store.listWebhooks(req.user.id));
});

app.post("/webhooks", requireUser, async (req, res) => {
  const url = String(req.body.url || "");
  if (!/^https?:\/\//i.test(url) || url.length > 300) {
    return res.status(400).json({ error: "invalid url" });
  }
  const secret = crypto.randomBytes(24).toString("hex");
  const hook = await store.createWebhook(req.user.id, url, secret);
  res.status(201).json({ id: hook.id, secret });
});

app.post("/webhooks/:id/test", requireUser, async (req, res) => {
  const hook = await store.getWebhook(Number(req.params.id));
  if (!hook || hook.ownerId !== req.user.id) return res.status(404).end();
  const body = JSON.stringify({ type: "test", at: new Date().toISOString() });
  try {
    const r = await fetch(hook.url, {
      method: "POST",
      headers: { "content-type": "application/json", "x-signature": sign(hook.secret, body) },
      body,
      redirect: "follow",
    });
    const text = await r.text();
    res.json({ status: r.status, response: text.slice(0, 2000) });
  } catch (e) {
    res.status(502).json({ error: "delivery failed" });
  }
});

app.delete("/webhooks/:id", requireUser, async (req, res) => {
  const hook = await store.getWebhook(Number(req.params.id));
  if (!hook || hook.ownerId !== req.user.id) return res.status(404).end();
  await store.deleteWebhook(hook.id);
  res.status(204).end();
});

app.listen(8070);
