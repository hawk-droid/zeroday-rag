// Product search page of the store (server-rendered).
const express = require("express");
const { searchProducts, countProducts } = require("./catalog");

const router = express.Router();

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

function renderItem(p) {
  return `<li class="product">
    <a href="/p/${encodeURIComponent(p.slug)}">${escapeHtml(p.name)}</a>
    <span class="price">${Number(p.priceCents / 100).toFixed(2)} EUR</span>
  </li>`;
}

router.get("/search", async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim();
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    if (q.length === 0) return res.redirect("/");
    if (q.length > 120) return res.status(400).send("Search text is too long.");

    const [items, total] = await Promise.all([searchProducts(q, page), countProducts(q)]);
    const list = items.map(renderItem).join("\n");
    res.type("html").send(`<!doctype html>
<title>Search</title>
<h1>${total} results for "${q}"</h1>
<ul>${list}</ul>
<a href="/search?q=${encodeURIComponent(q)}&page=${page + 1}">Next page</a>`);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
