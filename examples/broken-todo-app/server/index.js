const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors({ origin: true, credentials: true }));

app.post("/login", (req, res) => {
  const token = jwt.sign({ user: req.body.user }, "secret");
  res.json({ token });
});

app.listen(3001);
