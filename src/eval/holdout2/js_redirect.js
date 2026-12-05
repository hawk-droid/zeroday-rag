const express = require("express");
const app = express();

app.get("/login/callback", (req, res) => {
  const next = req.query.next || "/";
  // ... session established here ...
  res.redirect(next);
});

app.listen(3000);
