// Admin network diagnostics endpoint for the internal dashboard.
const express = require("express");
const { exec } = require("child_process");
const rateLimit = require("./ratelimit");

const router = express.Router();
const HOST_RE = /[a-zA-Z0-9.-]+/;
const MAX_COUNT = 5;

function requireOperator(req, res, next) {
  if (!req.user || !req.user.roles.includes("operator")) {
    return res.status(403).json({ error: "forbidden" });
  }
  next();
}

router.post("/diag/ping", requireOperator, rateLimit(10), (req, res) => {
  const host = String(req.body.host || "").trim();
  const count = Math.min(parseInt(req.body.count, 10) || 1, MAX_COUNT);
  if (!HOST_RE.test(host)) {
    return res.status(400).json({ error: "invalid host" });
  }
  const started = Date.now();
  exec(`ping -c ${count} ${host}`, { timeout: 10000 }, (err, stdout, stderr) => {
    res.json({
      ok: !err,
      ms: Date.now() - started,
      output: (stdout || stderr || "").split("\n").slice(-4),
    });
  });
});

router.get("/diag/uptime", requireOperator, (req, res) => {
  res.json({ uptime: process.uptime(), pid: process.pid });
});

module.exports = router;
