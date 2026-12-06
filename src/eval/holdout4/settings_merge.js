// User preference storage: clients PATCH a partial settings object that is
// deep-merged into the stored defaults.
const express = require("express");
const router = express.Router();

const DEFAULTS = {
  theme: "light",
  notifications: { email: true, push: false },
  editor: { tabSize: 2, wordWrap: true },
};

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === "__proto__") continue;
    if (isObject(source[key])) {
      if (!isObject(target[key])) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

router.patch("/settings", async (req, res) => {
  if (!req.session.userId) return res.status(401).end();
  const stored = (await req.app.locals.db.getSettings(req.session.userId)) || {};
  const merged = deepMerge(deepMerge({}, DEFAULTS), stored);
  deepMerge(merged, req.body || {});
  await req.app.locals.db.saveSettings(req.session.userId, merged);
  res.json(merged);
});

module.exports = router;
