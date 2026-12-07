'use strict';

/**
 * NV ProjectLab — Login Page Security Review
 * ==========================================
 * HARDENED login application: the same feature set as vulnerable_login.js,
 * with every finding fixed. Each fix is tagged `FIX-n` (matches VULN-n / README).
 *
 *   FIX-1  Parameterized queries (prepared statements) only
 *   FIX-2  bcrypt password hashing (cost 12, per-password salt) + constant-ish timing
 *   FIX-3  Layered brute-force protection:
 *            - per (username, IP): 3 free failures, then exponential backoff (1s,2s,4s… max 15 min)
 *            - per username (all IPs): adaptive challenge after 5 failures / 15 min (no hard lockout)
 *            - per IP (all usernames): 30 failures / 15 min -> 429 (password spraying)
 *            - attempts are counted *before* bcrypt runs, so parallel requests cannot race past the limit
 *   FIX-4  One generic error message for every authentication failure + dummy-hash timing equalisation
 *   FIX-5  Output encoding (HTML escaping) for every reflected value + strict CSP
 *   FIX-6  256-bit CSPRNG session ID, __Host- cookie with HttpOnly; Secure; SameSite=Strict,
 *          session regeneration on login, idle + absolute timeout, server-side logout
 *   FIX-7  HTTPS support (TLS_KEY_FILE / TLS_CERT_FILE) + HSTS when served over TLS, Secure cookies
 *   FIX-8  Security headers, no X-Powered-By, generic 500 page (details only in server log)
 *   FIX-9  Origin / Sec-Fetch-Site check on state-changing requests + SameSite=Strict
 *
 * Run:  npm run start:secure   ->  http://localhost:3002
 */

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const { DatabaseSync } = require('node:sqlite');
const SEED_USERS = require('./seed_users');

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
const HOST = '127.0.0.1'; // localhost only
const PORT = Number(process.env.SECURE_PORT || 3002);
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'secure.db');

const BCRYPT_COST = 12;
const MAX_USERNAME_LEN = 64;
const MAX_PASSWORD_BYTES = 72; // bcrypt only uses the first 72 bytes — reject longer input explicitly

const WINDOW_MS = 15 * 60 * 1000;        // sliding window for all counters
const FREE_FAILURES = 3;                 // per (username, IP) before backoff starts
const BASE_DELAY_MS = 1000;              // 1s, 2s, 4s, 8s ...
const MAX_DELAY_MS = 15 * 60 * 1000;     // backoff cap
const USER_CHALLENGE_THRESHOLD = 5;      // failures per username (any IP) -> challenge required
const IP_MAX_FAILURES = 30;              // failures per IP (any username) -> 429

const SESSION_IDLE_MS = 15 * 60 * 1000;
const SESSION_ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const COOKIE_NAME = '__Host-sid'; // __Host- prefix: Secure, Path=/, no Domain -> cannot be set by subdomains

const GENERIC_ERROR = 'Invalid username or password.';

// FIX-7: optional TLS. In production TLS is usually terminated at a reverse proxy.
const TLS = process.env.TLS_KEY_FILE && process.env.TLS_CERT_FILE
  ? { key: fs.readFileSync(process.env.TLS_KEY_FILE), cert: fs.readFileSync(process.env.TLS_CERT_FILE) }
  : null;

// ---------------------------------------------------------------------------
// Database — FIX-1 + FIX-2
// ---------------------------------------------------------------------------
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.rmSync(DB_FILE, { force: true });
const db = new DatabaseSync(DB_FILE);
db.exec(`
  CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,      -- bcrypt: $2b$12$<22-char salt><31-char hash>
    role          TEXT NOT NULL
  )
`);
const insertUser = db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)');
for (const u of SEED_USERS) {
  insertUser.run(u.username, bcrypt.hashSync(u.password, BCRYPT_COST), u.role);
}
// FIX-1: the only lookup query — a prepared statement with a bound parameter.
const findUserByName = db.prepare('SELECT id, username, password_hash, role FROM users WHERE username = ?');

// FIX-4: compared against when the user does not exist, so both paths cost one bcrypt.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), BCRYPT_COST);

// ---------------------------------------------------------------------------
// FIX-3: brute-force protection (in-memory; use Redis or similar when running >1 instance)
// ---------------------------------------------------------------------------
const pairState = new Map();    // "username|ip" -> { failures, lastFailure, blockedUntil }
const userFailures = new Map(); // username -> [timestamps]
const ipFailures = new Map();   // ip -> [timestamps]

function recent(map, key, now = Date.now()) {
  const list = map.get(key);
  if (!list) return [];
  while (list.length && list[0] <= now - WINDOW_MS) list.shift();
  if (!list.length) map.delete(key);
  return list;
}
function push(map, key, now) {
  const list = recent(map, key, now);
  list.push(now);
  map.set(key, list);
}

const limiter = {
  /** Is this attempt allowed at all? Runs before any password work. */
  check(user, ip) {
    const now = Date.now();
    const ipList = recent(ipFailures, ip, now);
    if (ipList.length >= IP_MAX_FAILURES) {
      return { blocked: true, retryAfterSec: Math.ceil((ipList[0] + WINDOW_MS - now) / 1000) };
    }
    const p = pairState.get(`${user}|${ip}`);
    if (p && p.blockedUntil > now) {
      return { blocked: true, retryAfterSec: Math.ceil((p.blockedUntil - now) / 1000) };
    }
    return { blocked: false, challengeRequired: this.challengeRequired(user) };
  },

  challengeRequired(user) {
    return recent(userFailures, user).length >= USER_CHALLENGE_THRESHOLD;
  },

  /** Counted pessimistically BEFORE bcrypt, so concurrent requests can't slip through. */
  recordAttempt(user, ip) {
    const now = Date.now();
    const key = `${user}|${ip}`;
    let p = pairState.get(key);
    if (!p || now - p.lastFailure > WINDOW_MS) p = { failures: 0, lastFailure: 0, blockedUntil: 0 };
    p.failures += 1;
    p.lastFailure = now;
    if (p.failures > FREE_FAILURES) {
      const delay = BASE_DELAY_MS * 2 ** (p.failures - FREE_FAILURES - 1);
      p.blockedUntil = now + Math.min(delay, MAX_DELAY_MS);
    }
    pairState.set(key, p);
    push(userFailures, user, now);
    push(ipFailures, ip, now);
  },

  /** Correct password: undo the pessimistic count and clear this user's backoff from this IP. */
  recordSuccess(user, ip) {
    pairState.delete(`${user}|${ip}`);
    recent(userFailures, user).pop();
    recent(ipFailures, ip).pop();
  },
};

// Adaptive challenge — a simple arithmetic question standing in for a real
// CAPTCHA (Cloudflare Turnstile / hCaptcha / reCAPTCHA) in this offline lab.
const challenges = new Map(); // id -> { answer, user, expires }
const challenge = {
  issue(user) {
    const a = crypto.randomInt(2, 10);
    const b = crypto.randomInt(2, 10);
    const id = crypto.randomBytes(16).toString('base64url');
    challenges.set(id, { answer: String(a + b), user, expires: Date.now() + 5 * 60 * 1000 });
    return { id, question: `What is ${a} + ${b}?` };
  },
  verify(id, answer, user) {
    if (typeof id !== 'string' || typeof answer !== 'string') return false;
    const c = challenges.get(id);
    challenges.delete(id); // single use
    return Boolean(c && c.user === user && c.expires > Date.now() && c.answer === answer.trim());
  },
};

// FIX-6: server-side sessions
const sessions = new Map(); // sid -> { userId, username, role, created, lastSeen }

// Periodic cleanup so the in-memory maps cannot grow without bound.
setInterval(() => {
  const now = Date.now();
  for (const k of [...userFailures.keys()]) recent(userFailures, k, now);
  for (const k of [...ipFailures.keys()]) recent(ipFailures, k, now);
  for (const [k, p] of pairState) if (now - p.lastFailure > WINDOW_MS && p.blockedUntil < now) pairState.delete(k);
  for (const [k, c] of challenges) if (c.expires < now) challenges.delete(k);
  for (const [k, s] of sessions) if (now - s.lastSeen > SESSION_IDLE_MS || now - s.created > SESSION_ABSOLUTE_MS) sessions.delete(k);
}, 60 * 1000).unref();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
// FIX-5: HTML output encoding
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[c]));

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function sessionCookie(value, maxAgeZero = false) {
  // FIX-6 / FIX-7 / FIX-9
  return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict${maxAgeZero ? '; Max-Age=0' : ''}`;
}

// Never trust X-Forwarded-For unless a known reverse proxy sets it (trust proxy stays off).
const clientIp = (req) => req.socket.remoteAddress || 'unknown';

function page(title, body) {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/static/style.css"></head><body>
<p class="banner">Hardened lab app — localhost only</p>
${body}
</body></html>`;
}

function loginPage({ message = '', username = '', challenge: ch = null } = {}) {
  return page('Login (secure)', `
<h1>Sign in</h1>
${message ? `<p class="error" role="alert">${escapeHtml(message)}</p>` : ''}
<form method="POST" action="/login" autocomplete="on">
  <label>Username <input name="username" value="${escapeHtml(username)}" maxlength="${MAX_USERNAME_LEN}" autocomplete="username" required></label>
  <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
  ${ch ? `
  <input type="hidden" name="challenge_id" value="${escapeHtml(ch.id)}">
  <label>Security check: <span class="q">${escapeHtml(ch.question)}</span>
    <input name="challenge_answer" inputmode="numeric" autocomplete="off" required></label>` : ''}
  <button type="submit">Login</button>
</form>`);
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------
const app = express();
app.disable('x-powered-by'); // FIX-8
app.set('trust proxy', false);

// FIX-8: security headers on every response
app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  });
  if (TLS) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'); // FIX-7
  next();
});

app.use(express.urlencoded({ extended: false, limit: '4kb', parameterLimit: 10 }));

app.get('/static/style.css', (req, res) => {
  res.type('text/css').send(`body{font-family:system-ui,sans-serif;max-width:420px;margin:60px auto;padding:0 16px;color:#222}
.banner{background:#1b5e20;color:#fff;padding:8px 12px;border-radius:6px;font-size:13px}
label{display:block;margin-top:12px} input{width:100%;padding:8px;box-sizing:border-box}
button{margin-top:16px;padding:8px 16px} .error{color:#b00020} .q{font-weight:600}`);
});

// FIX-9: reject cross-site state-changing requests
function requireSameOrigin(req, res, next) {
  const expected = `${TLS ? 'https' : 'http'}://${req.headers.host}`;
  const origin = req.get('origin');
  const site = req.get('sec-fetch-site');
  if ((origin && origin !== expected) || (site && !['same-origin', 'none'].includes(site))) {
    return res.status(403).send(page('Forbidden', '<h1>403 — cross-site request rejected</h1>'));
  }
  next();
}

// FIX-6: session lookup with idle + absolute timeout
function currentSession(req) {
  const sid = parseCookies(req)[COOKIE_NAME];
  const s = sid && sessions.get(sid);
  if (!s) return null;
  const now = Date.now();
  if (now - s.lastSeen > SESSION_IDLE_MS || now - s.created > SESSION_ABSOLUTE_MS) {
    sessions.delete(sid);
    return null;
  }
  s.lastSeen = now;
  return { sid, ...s };
}

app.get('/', (req, res) => res.send(loginPage()));

app.post('/login', requireSameOrigin, async (req, res, next) => {
  try {
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const ip = clientIp(req);

    // Input validation (same generic message — no hints)
    if (!username || username.length > MAX_USERNAME_LEN || !password || Buffer.byteLength(password) > MAX_PASSWORD_BYTES) {
      return res.status(400).send(loginPage({ message: GENERIC_ERROR, username }));
    }
    const userKey = username.toLowerCase();

    // FIX-3: throttle BEFORE touching the password -> no oracle while blocked, no CPU burn
    const gate = limiter.check(userKey, ip);
    if (gate.blocked) {
      res.set('Retry-After', String(gate.retryAfterSec));
      return res.status(429).send(loginPage({
        message: `Too many failed attempts. Please wait ${gate.retryAfterSec} second(s) and try again.`,
        username,
      }));
    }

    // FIX-3: adaptive challenge instead of a hard account lockout
    if (gate.challengeRequired && !challenge.verify(req.body.challenge_id, req.body.challenge_answer, userKey)) {
      return res.status(401).send(loginPage({
        message: 'Additional verification required. Please answer the security question.',
        username,
        challenge: challenge.issue(userKey),
      }));
    }

    limiter.recordAttempt(userKey, ip);

    // FIX-1 + FIX-2 + FIX-4
    const user = findUserByName.get(username);
    const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

    if (!user || !ok) {
      return res.status(401).send(loginPage({
        message: GENERIC_ERROR,
        username,
        challenge: limiter.challengeRequired(userKey) ? challenge.issue(userKey) : null,
      }));
    }

    limiter.recordSuccess(userKey, ip);

    // FIX-6: session regeneration (prevents session fixation) + strong token
    const oldSid = parseCookies(req)[COOKIE_NAME];
    if (oldSid) sessions.delete(oldSid);
    const sid = crypto.randomBytes(32).toString('base64url'); // 256 bits from a CSPRNG
    const now = Date.now();
    sessions.set(sid, { userId: user.id, username: user.username, role: user.role, created: now, lastSeen: now });
    res.set('Set-Cookie', sessionCookie(sid));
    return res.redirect(303, '/dashboard');
  } catch (err) {
    return next(err);
  }
});

app.get('/dashboard', (req, res) => {
  const s = currentSession(req);
  if (!s) return res.redirect(303, '/');
  res.send(page('Dashboard', `<h1>Dashboard</h1>
<p>Logged in as <b>${escapeHtml(s.username)}</b> (${escapeHtml(s.role)})</p>
<form method="POST" action="/logout"><button type="submit">Logout</button></form>`));
});

app.post('/logout', requireSameOrigin, (req, res) => {
  const sid = parseCookies(req)[COOKIE_NAME];
  if (sid) sessions.delete(sid); // FIX-6: destroyed server-side
  res.set('Set-Cookie', sessionCookie('', true));
  res.redirect(303, '/');
});

// FIX-8: generic error page, details only in the server log
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[secure] internal error:', err);
  res.status(500).send(page('Error', '<h1>Something went wrong. Please try again later.</h1>'));
});

const server = TLS ? https.createServer(TLS, app) : http.createServer(app);
server.listen(PORT, HOST, () => {
  const scheme = TLS ? 'https' : 'http';
  console.log(`[secure] hardened app listening on ${scheme}://${HOST}:${PORT}  (DB: ${DB_FILE})`);
  if (!TLS) console.log('[secure] note: plain HTTP for the local lab - set TLS_KEY_FILE/TLS_CERT_FILE (or use a TLS reverse proxy) outside localhost.');
});
