// Invoice service: customers may customise the greeting line on their invoices.
// Example input for the analysis demo only; do not deploy.
const express = require("express");
const ejs = require("ejs");

const app = express();
app.use(express.json());

const LAYOUT = "<html><body><h1>Invoice #<%= id %></h1>{{GREETING}}<p>Total: <%= total %></p></body></html>";

app.post("/invoices/:id/preview", (req, res) => {
  const greeting = req.body.greeting || "Thank you for your business!";
  const template = LAYOUT.replace("{{GREETING}}", "<p>" + greeting + "</p>");
  const html = ejs.render(template, { id: req.params.id, total: req.body.total || 0 });
  res.send(html);
});

app.listen(8081);
