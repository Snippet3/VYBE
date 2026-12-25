const express = require("express");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

async function setup() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(24) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id),
      receiver_id INTEGER REFERENCES users(id),
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      expires_at TIMESTAMPTZ NOT NULL
    );
  `);
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function auth(req, res, next) {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (!token) return res.status(401).json({ error: "Войдите в аккаунт" });

  const result = await pool.query(
    `SELECT users.id, users.username
     FROM sessions JOIN users ON users.id = sessions.user_id
     WHERE sessions.token_hash = $1 AND sessions.expires_at > NOW()`,
    [hashToken(token)]
  );

  if (!result.rows.length)
    return res.status(401).json({ error: "Сессия истекла" });

  req.user = result.rows[0];
  req.token = token;
  next();
}

app.post("/api/register", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username))
    return res.status(400).json({ error: "Неправильный никнейм" });

  if (password.length < 8)
    return res.status(400).json({ error: "Пароль должен быть от 8 символов" });

  try {
    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      "INSERT INTO users(username,password_hash) VALUES($1,$2) RETURNING id,username",
      [username, passwordHash]
    );

    const token = crypto.randomBytes(32).toString("hex");

    await pool.query(
      "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,NOW()+INTERVAL '30 days')",
      [hashToken(token), result.rows[0].id]
    );

    res.json({ user: result.rows[0], token });
  } catch (e) {
    if (e.code === "23505")
      return res.status(409).json({ error: "Ник уже занят" });

    res.status(500).json({ error: "Ошибка регистрации" });
  }
});

app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  try {
    const result = await pool.query(
      "SELECT * FROM users WHERE LOWER(username)=LOWER($1)",
      [username]
    );

    if (!result.rows.length ||
        !(await bcrypt.compare(password, result.rows[0].password_hash))) {
      return res.status(401).json({ error: "Неверный логин или пароль" });
    }

    const user = {
      id: result.rows[0].id,
      username: result.rows[0].username
    };

    const token = crypto.randomBytes(32).toString("hex");

    await pool.query(
      "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,NOW()+INTERVAL '30 days')",
      [hashToken(token), user.id]
    );

    res.json({ user, token });
  } catch {
    res.status(500).json({ error: "Ошибка входа" });
  }
});

app.get("/api/me", auth, (req, res) => {
  res.json({ user: req.user });
});

app.post("/api/logout", auth, async (req, res) => {
  await pool.query(
    "DELETE FROM sessions WHERE token_hash=$1",
    [hashToken(req.token)]
  );
  res.json({ ok: true });
});

app.get("/api/posts", async (req, res) => {
  const result = await pool.query(`
    SELECT posts.id, posts.body, posts.created_at, users.username
    FROM posts JOIN users ON users.id=posts.user_id
    ORDER BY posts.created_at DESC
  `);

  res.json({ posts: result.rows });
});

app.post("/api/posts", auth, async (req, res) => {
  const body = String(req.body.body || "").trim();

  if (!body || body.length > 1000)
    return res.status(400).json({ error: "Неправильный текст" });

  const result = await pool.query(
    "INSERT INTO posts(user_id,body) VALUES($1,$2) RETURNING *",
    [req.user.id, body]
  );

  res.json({ post: result.rows[0] });
});

app.get("/api/users", auth, async (req, res) => {
  const result = await pool.query(
    "SELECT id,username FROM users WHERE id<>$1",
    [req.user.id]
  );

  res.json({ users: result.rows });
});

app.get("/api/messages/:id", auth, async (req, res) => {
  const result = await pool.query(
    `SELECT * FROM messages
     WHERE (sender_id=$1 AND receiver_id=$2)
     OR (sender_id=$2 AND receiver_id=$1)
     ORDER BY created_at`,
    [req.user.id, Number(req.params.id)]
  );

  res.json({ messages: result.rows });
});

app.post("/api/messages", auth, async (req, res) => {
  const { receiverId, body } = req.body;

  if (!body || body.length > 2000)
    return res.status(400).json({ error: "Неправильное сообщение" });

  await pool.query(
    "INSERT INTO messages(sender_id,receiver_id,body) VALUES($1,$2,$3)",
    [req.user.id, receiverId, body]
  );

  res.json({ ok: true });
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

setup()
  .then(() => {
    app.listen(PORT, () => console.log("VYBE запущен"));
  })
  .catch(console.error);
