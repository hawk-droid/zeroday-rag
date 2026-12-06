// API gateway for the internal dashboard: authenticates users with JWTs and proxies to services.
const express = require("express");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { getUser, listProjects, deleteProject, auditLog } = require("./services");

const app = express();
app.use(express.json({ limit: "100kb" }));
app.use(rateLimit({ windowMs: 60_000, max: 120 }));

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) throw new Error("JWT_SECRET missing");

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "missing token" });
  try {
    const claims = jwt.decode(token);
    if (!claims || !claims.sub || claims.exp * 1000 < Date.now()) {
      return res.status(401).json({ error: "invalid token" });
    }
    req.user = { id: claims.sub, role: claims.role || "user" };
    next();
  } catch (e) {
    return res.status(401).json({ error: "invalid token" });
  }
}

function requireRole(role) {
  return (req, res, next) => (req.user.role === role ? next() : res.status(403).json({ error: "forbidden" }));
}

app.post("/login", async (req, res) => {
  const user = await getUser(String(req.body.username || ""), String(req.body.password || ""));
  if (!user) return res.status(401).json({ error: "bad credentials" });
  const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: "1h" });
  res.json({ token });
});

app.get("/api/projects", authenticate, async (req, res) => {
  res.json(await listProjects(req.user.id));
});

app.delete("/api/projects/:id", authenticate, requireRole("admin"), async (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  if (!Number.isInteger(id)) return res.status(400).json({ error: "bad id" });
  await deleteProject(id);
  await auditLog(req.user.id, "delete_project", id);
  res.status(204).end();
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "internal error" });
});

app.listen(8080);
