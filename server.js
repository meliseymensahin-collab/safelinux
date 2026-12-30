const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || "safelinux-super-secret-2026";
const STRONG_PW = /^(?=.*[a-z])(?=.*[A-Z])(?=.*[^a-zA-Z0-9]).{8,}$/;

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const db = new sqlite3.Database("./safelinux.db");
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nickname TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    command TEXT NOT NULL,
    risk INTEGER NOT NULL,
    status TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

app.post("/api/register", async (req, res) => {
  const { nickname, password } = req.body || {};
  const nick = (nickname || "").trim();
  if (nick.length < 3) {
    return res.status(400).json({ error: "Nickname must be at least 3 characters." });
  }
  if (!STRONG_PW.test(password || "")) {
    return res.status(400).json({ error: "Password: min 8 chars, 1 uppercase, 1 lowercase, 1 special char." });
  }
  try {
    const hash = await bcrypt.hash(password, 10);
    db.run("INSERT INTO users (nickname, password_hash) VALUES (?, ?)", [nick, hash], function (err) {
      if (err) return res.status(409).json({ error: "Nickname already taken." });
      res.status(201).json({ ok: true, message: "Registration approved! Please log in.", nickname: nick });
    });
  } catch (e) {
    res.status(500).json({ error: "Registration failed." });
  }
});

app.post("/api/login", (req, res) => {
  const { nickname, password } = req.body || {};
  const nick = (nickname || "").trim();
  db.get("SELECT * FROM users WHERE nickname = ?", [nick], async (err, user) => {
    if (err || !user || !(await bcrypt.compare(password || "", user.password_hash))) {
      return res.status(401).json({ error: "Wrong nickname or password." });
    }
    const token = jwt.sign({ id: user.id, nickname: user.nickname }, SECRET, { expiresIn: "7d" });
    res.cookie("token", token, { httpOnly: true, sameSite: "lax" }).json({ nickname: user.nickname });
  });
});

app.post("/api/logout", (req, res) => res.clearCookie("token").json({ ok: true }));

function auth(req, res, next) {
  try {
    req.user = jwt.verify(req.cookies.token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Unauthorized" });
  }
}

app.get("/api/me", auth, (req, res) => res.json({ nickname: req.user.nickname }));

app.post("/api/log", auth, (req, res) => {
  const { command, risk, status } = req.body || {};
  db.run(
    "INSERT INTO logs (user_id, command, risk, status) VALUES (?, ?, ?, ?)",
    [req.user.id, String(command || ""), Number(risk || 0), String(status || "")],
    () => res.json({ ok: true })
  );
});

app.get("/api/logs", auth, (req, res) => {
  db.all(
    "SELECT command, risk, status, created_at FROM logs WHERE user_id = ? ORDER BY id DESC LIMIT 100",
    [req.user.id],
    (err, rows) => res.json(rows || [])
  );
});

app.listen(PORT, () => console.log(`SafeLinux running on http://localhost:${PORT}`));
