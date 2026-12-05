const express = require("express");
const app = express();

const EMAIL = /^([a-zA-Z0-9]+\.?)+@([a-zA-Z0-9]+\.)+[a-zA-Z]{2,}$/;

app.get("/subscribe", (req, res) => {
  const email = String(req.query.email || "");
  if (!EMAIL.test(email)) return res.status(400).send("bad email");
  res.send("subscribed");
});

app.listen(3000);
