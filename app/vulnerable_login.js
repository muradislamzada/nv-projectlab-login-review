'use strict';

/**
 * NV ProjectLab — Login Page Security Review
 * ==========================================
 * INTENTIONALLY VULNERABLE login application.
 *
 *   !!! FOR LOCAL SECURITY TRAINING ONLY — NEVER DEPLOY, NEVER EXPOSE !!!
 *
 * The server binds to 127.0.0.1 only. Every vulnerability is marked with a
 * `VULN-n` tag that matches the finding IDs in README.md:
 *
 *   VULN-1  SQL Injection (string-concatenated queries)            Critical
 *   VULN-2  Plain-text password storage                            High
 *   VULN-3  No brute-force / rate-limit protection                 High
 *   VULN-4  User enumeration via different error messages          Medium
 *   VULN-5  Reflected XSS (username echoed without escaping)       Medium
 *   VULN-6  Insecure session (weak token, no cookie flags, no TTL) Medium
 *   VULN-7  No HTTPS (credentials & cookie travel in clear text)   Medium
 *   VULN-8  Information disclosure + missing security headers      Low
 *   VULN-9  Login CSRF (no Origin check, no SameSite)              Low
 *
 * Run:  npm run start:vulnerable   ->  http://127.0.0.1:3001
 */

const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const SEED_USERS = require('./seed_users');

const HOST = '127.0.0.1'; // localhost only — never bind to 0.0.0.0
const PORT = Number(process.env.VULN_PORT || 3001);
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'vulnerable.db');

// ---------------------------------------------------------------------------
// Database (fresh on every start so the lab is reproducible)
// ---------------------------------------------------------------------------
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.rmSync(DB_FILE, { force: true });
const db = new DatabaseSync(DB_FILE);
db.exec(`
  CREATE TABLE users (
    id       INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,          -- VULN-2: the password itself, in clear text
    role     TEXT NOT NULL
  )
`);
const insertUser = db.prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?)');
for (const u of SEED_USERS) {
  insertUser.run(u.username, u.password, u.role); // VULN-2: no hashing at all
}

// VULN-6: in-memory sessions that never expire
const sessions = new Map();

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------
const app = express();
// VULN-8: Express default `X-Powered-By: Express` header is left enabled,
//         and no security headers (CSP, X-Frame-Options, nosniff...) are set.
app.use(express.urlencoded({ extended: false }));

function page(title, body) {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>${title}</title>
<style>
  body{font-family:system-ui,sans-serif;max-width:420px;margin:60px auto;padding:0 16px;color:#222}
  .banner{background:#b00020;color:#fff;padding:8px 12px;border-radius:6px;font-size:13px}
  label{display:block;margin-top:12px} input{width:100%;padding:8px;box-sizing:border-box}
  button{margin-top:16px;padding:8px 16px} .error{color:#b00020} pre{white-space:pre-wrap;background:#f4f4f4;padding:8px}
</style></head><body>
<p class="banner">VULNERABLE LAB APP — localhost only</p>
${body}
</body></html>`;
}

const loginForm = (msg = '') => page('Login (vulnerable)', `
<h1>Sign in</h1>
${msg}
<form method="POST" action="/login">
  <label>Username <input name="username" autocomplete="username"></label>
  <label>Password <input name="password" type="password" autocomplete="current-password"></label>
  <button type="submit">Login</button>
</form>`);

function getCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return undefined;
}

app.get('/', (req, res) => res.send(loginForm()));

// VULN-3: no rate limit, no delay, no challenge — unlimited guesses per second.
// VULN-9: no Origin / CSRF check — any website can auto-submit this form.
app.post('/login', (req, res) => {
  const username = String(req.body?.username ?? '');
  const password = String(req.body?.password ?? '');

  // VULN-1: user input is concatenated straight into the SQL string.
  //   username = admin' --                 -> authentication bypass
  //   username = ' UNION SELECT ... --     -> data extraction
  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;

  let user;
  try {
    user = db.prepare(sql).get();
  } catch (err) {
    // VULN-8: raw database error and the full query are shown to the client.
    return res.status(500).send(page('Database error', `
      <h1>Database error</h1>
      <p class="error">${err.message}</p>
      <pre>${sql}</pre>`));
  }

  if (user) {
    // VULN-6: predictable, non-cryptographic token (Math.random) ...
    const sid = Math.random().toString(36).slice(2);
    sessions.set(sid, { id: user.id, username: user.username, role: user.role });
    // ... and a cookie without HttpOnly / Secure / SameSite / expiry.
    res.setHeader('Set-Cookie', `session=${sid}; Path=/`);
    // VULN-5: value coming from the DB/query is rendered without escaping.
    return res.send(page('Welcome', `
      <h1>Welcome, ${user.username}!</h1>
      <p>Role: ${user.role}</p>
      <p><a href="/dashboard">Go to dashboard</a></p>`));
  }

  // VULN-4: a second (also injectable) query tells the attacker whether the
  //         username exists, and the message differs accordingly.
  let exists = false;
  try {
    exists = Boolean(db.prepare(`SELECT 1 FROM users WHERE username = '${username}'`).get());
  } catch { /* ignore */ }

  // VULN-5: the username is reflected into HTML without escaping -> XSS.
  const msg = exists
    ? `<p class="error">Incorrect password for user <b>${username}</b>.</p>`
    : `<p class="error">User <b>${username}</b> does not exist.</p>`;
  return res.status(401).send(loginForm(msg));
});

app.get('/dashboard', (req, res) => {
  const s = sessions.get(getCookie(req, 'session'));
  if (!s) return res.redirect('/');
  res.send(page('Dashboard', `<h1>Dashboard</h1><p>Logged in as ${s.username} (${s.role})</p>
    <form method="POST" action="/logout"><button>Logout</button></form>`));
});

app.post('/logout', (req, res) => {
  // VULN-6: the session is not destroyed server-side; the cookie is only overwritten.
  res.setHeader('Set-Cookie', 'session=; Path=/');
  res.redirect('/');
});

// VULN-7: plain HTTP only.
app.listen(PORT, HOST, () => {
  console.log(`[vulnerable] INTENTIONALLY VULNERABLE app listening on http://${HOST}:${PORT}  (DB: ${DB_FILE})`);
});
