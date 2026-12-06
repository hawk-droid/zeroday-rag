const express = require("express");
const { execFile } = require("child_process");
const app = express();

const NAME = /^[a-z0-9_-]{1,40}$/;

app.post("/archive/:project", (req, res) => {
  const project = req.params.project;
  if (!NAME.test(project)) return res.status(400).send("bad name");
  execFile("tar", ["-czf", `/backups/${project}.tgz`, "-C", "/projects", project], (err) => {
    if (err) return res.status(500).send("failed");
    res.send("ok");
  });
});
