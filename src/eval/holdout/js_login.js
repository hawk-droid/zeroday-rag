const express = require("express");
const { MongoClient } = require("mongodb");
const app = express();
app.use(express.json());

let users;
MongoClient.connect("mongodb://127.0.0.1:27017").then(c => { users = c.db("shop").collection("users"); });

app.post("/login", async (req, res) => {
  const user = await users.findOne({ username: req.body.username, password: req.body.password });
  if (!user) return res.status(401).json({ ok: false });
  res.json({ ok: true, role: user.role });
});

app.listen(3000);
