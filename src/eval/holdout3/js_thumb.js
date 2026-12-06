const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/thumb", (req, res) => {
  const file = req.query.file;
  const size = parseInt(req.query.size, 10) || 128;
  exec(`convert uploads/${file} -resize ${size}x${size} thumbs/${file}.png`, (err) => {
    if (err) return res.status(500).send("failed");
    res.sendFile(`${__dirname}/thumbs/${file}.png`);
  });
});
