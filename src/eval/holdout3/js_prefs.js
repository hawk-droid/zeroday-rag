const express = require("express");
const app = express();
app.use(express.json());

const defaults = { theme: "light", lang: "en" };

function deepAssign(target, src) {
  for (const key of Object.keys(src)) {
    if (src[key] && typeof src[key] === "object") {
      if (!target[key]) target[key] = {};
      deepAssign(target[key], src[key]);
    } else {
      target[key] = src[key];
    }
  }
  return target;
}

app.post("/prefs", (req, res) => {
  const prefs = deepAssign({}, defaults);
  deepAssign(prefs, JSON.parse(req.body.raw || "{}"));
  res.json(prefs);
});
