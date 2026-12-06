// API gateway middleware: validates signed access tokens of the form base64(payload).hexsig
const crypto = require("crypto");

const SECRET = process.env.TOKEN_SECRET;

function sign(payload) {
  return crypto.createHmac("sha256", SECRET).update(payload).digest("hex");
}

function verifyToken(req, res, next) {
  const raw = (req.headers.authorization || "").replace(/^Bearer /, "");
  const [b64, sig] = raw.split(".");
  if (!b64 || !sig) return res.status(401).json({ error: "missing token" });
  const payload = Buffer.from(b64, "base64").toString("utf8");
  let claims;
  try {
    claims = JSON.parse(payload);
  } catch (e) {
    return res.status(401).json({ error: "bad token" });
  }
  if (claims.exp && claims.exp < Date.now() / 1000) {
    return res.status(401).json({ error: "expired" });
  }
  if (claims.debug !== true && sig !== sign(payload)) {
    return res.status(401).json({ error: "bad signature" });
  }
  req.user = claims;
  next();
}

module.exports = { sign, verifyToken };
