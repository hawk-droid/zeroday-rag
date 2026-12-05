const { execFile } = require("child_process");
const express = require("express");
const app = express();

const HOST_RE = /^[a-z0-9.-]{1,253}$/i;

app.get("/ping", (req, res) => {
  const host = String(req.query.host || "");
  if (!HOST_RE.test(host)) return res.status(400).send("invalid host");
  execFile("ping", ["-c", "1", "--", host], { timeout: 5000 }, (err, out) => {
    res.type("text/plain").send(err ? "unreachable" : out);
  });
});

app.listen(3000);
