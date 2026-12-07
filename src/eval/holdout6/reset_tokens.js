// Password reset: issues a one-time token by e-mail and lets the user set a new password.
const crypto = require("crypto");
const db = require("./db");
const mailer = require("./mailer");
const { hashPassword } = require("./passwords");

const TOKEN_TTL_MS = 30 * 60 * 1000;

function newResetToken() {
  let token = "";
  while (token.length < 32) {
    token += Math.random().toString(36).slice(2);
  }
  return token.slice(0, 32);
}

async function requestReset(req, res) {
  const email = String(req.body.email || "").toLowerCase();
  const user = await db.users.findByEmail(email);
  if (user) {
    const token = newResetToken();
    const digest = crypto.createHash("sha256").update(token).digest("hex");
    await db.resetTokens.insert({ userId: user.id, digest, expiresAt: Date.now() + TOKEN_TTL_MS });
    await mailer.send(email, "Password reset", `https://shop.example.com/reset?token=${token}`);
  }
  res.json({ ok: true }); // same answer whether or not the account exists
}

async function completeReset(req, res) {
  const token = String(req.body.token || "");
  const digest = crypto.createHash("sha256").update(token).digest("hex");
  const row = await db.resetTokens.findByDigest(digest);
  if (!row || row.expiresAt < Date.now()) {
    return res.status(400).json({ error: "invalid or expired token" });
  }
  await db.users.setPassword(row.userId, await hashPassword(String(req.body.password)));
  await db.resetTokens.delete(row.id);
  res.json({ ok: true });
}

module.exports = { requestReset, completeReset };
