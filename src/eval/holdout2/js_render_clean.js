const express = require("express");
const app = express();

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

app.get("/hello", (req, res) => {
  res.send("<p>Hello " + escapeHtml(req.query.name || "guest") + "</p>");
});

app.listen(3000);
