const express = require("express");
const path = require("path");
const fs = require("fs");
const app = express();
const BASE = path.resolve(__dirname, "public");

app.get("/file", (req, res) => {
  const target = path.resolve(BASE, String(req.query.name || ""));
  if (!target.startsWith(BASE + path.sep)) return res.status(403).end();
  fs.readFile(target, (err, data) => (err ? res.status(404).end() : res.send(data)));
});

app.listen(3000);
