const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");

const secret = process.env.JWT_SECRET;
if (!secret) throw new Error("JWT_SECRET is not set");

const app = express();
app.use(cors({ origin: ["https://todo.example.com"], credentials: true }));

app.get("/todos/:id", async (req, res) => {
  const rows = await db.query("SELECT * FROM todos WHERE id = $1", [req.params.id]);
  res.json(rows);
});

app.post("/login", (req, res) => {
  res.json({ token: jwt.sign({ user: req.user.id }, secret, { expiresIn: "1h" }) });
});
