'use strict';
// MAR-D GTA6 Pro server: accounts, sessions, Pro progress sync and Stripe payments.
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');

const CFG = {
  port: Number(process.env.PORT || 3000),
  appUrl: (process.env.APP_URL || 'http://localhost:3000').replace(/\/$/, ''),
  dataDir: process.env.DATA_DIR || path.join(__dirname, 'data'),
  stripeKey: (process.env.STRIPE_SECRET_KEY || '').trim(),
  stripeWebhookSecret: (process.env.STRIPE_WEBHOOK_SECRET || '').trim(),
  stripePriceId: (process.env.STRIPE_PRICE_ID || '').trim(),
  priceLabel: process.env.PRICE_LABEL || '£3.99',
  wasLabel: process.env.WAS_LABEL || '',
  maxDevices: Number(process.env.MAX_DEVICES || 3),
  adminEmails: (process.env.ADMIN_EMAILS || '').split(',').map((e) => e.trim().toLowerCase()).filter(Boolean),
};
const SECURE = CFG.appUrl.startsWith('https://');
const COOKIE = 'mard_s';
const SESSION_DAYS = 90;
const CHEAT_COUNT = 61;

fs.mkdirSync(CFG.dataDir, { recursive: true });
const db = new DatabaseSync(path.join(CFG.dataDir, 'mard.db'));
db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  pass TEXT NOT NULL,
  pro INTEGER NOT NULL DEFAULT 0,
  pro_at TEXT,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS progress (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  un TEXT NOT NULL DEFAULT '[]',
  fav TEXT NOT NULL DEFAULT '[]',
  updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payments (
  checkout_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  payment_intent TEXT,
  amount INTEGER,
  currency TEXT,
  status TEXT NOT NULL,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gifts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  note TEXT,
  by_admin TEXT NOT NULL,
  status TEXT NOT NULL,
  created TEXT NOT NULL,
  claimed TEXT,
  revoked TEXT,
  revoked_by TEXT
);
CREATE INDEX IF NOT EXISTS gifts_email ON gifts(email);
CREATE TABLE IF NOT EXISTS payment_records (
  checkout_id TEXT PRIMARY KEY,
  payment_intent TEXT,
  amount INTEGER,
  currency TEXT,
  status TEXT,
  created TEXT,
  account_deleted TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  created TEXT NOT NULL
);
`);

// Add newer progress columns to databases created before they existed.
{
  const cols = db.prepare('PRAGMA table_info(progress)').all().map((c) => c.name);
  if (!cols.includes('missions')) db.exec("ALTER TABLE progress ADD COLUMN missions TEXT NOT NULL DEFAULT '[]'");
  if (!cols.includes('collect')) db.exec("ALTER TABLE progress ADD COLUMN collect TEXT NOT NULL DEFAULT '{}'");
}

// Pro content: mission list and collectibles. Served only to Pro accounts.
const GAME = JSON.parse(fs.readFileSync(path.join(__dirname, 'content', 'game.json'), 'utf8'));
const MISSION_IDS = new Set(GAME.missions.map((m) => m.id));
const COLLECT_MAX = Object.fromEntries(GAME.collectibles.map((c) => [c.id, c.total]));

const now = () => new Date().toISOString();
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Passwords: scrypt with a random salt, compared in constant time.
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}
function checkPassword(pw, stored) {
  const [alg, saltHex, hashHex] = String(stored).split('$');
  if (alg !== 'scrypt' || !saltHex || !hashHex) return false;
  const want = Buffer.from(hashHex, 'hex');
  const got = crypto.scryptSync(pw, Buffer.from(saltHex, 'hex'), want.length);
  return crypto.timingSafeEqual(want, got);
}
const DUMMY_HASH = hashPassword(crypto.randomBytes(12).toString('hex'));

// Small in-memory rate limiter for sign-in and sign-up.
const hits = new Map();
function limited(key, max = 10, windowMs = 15 * 60 * 1000) {
  const t = Date.now();
  const list = (hits.get(key) || []).filter((x) => t - x < windowMs);
  list.push(t);
  hits.set(key, list);
  return list.length > max;
}
setInterval(() => {
  const t = Date.now();
  for (const [k, v] of hits) if (!v.some((x) => t - x < 15 * 60 * 1000)) hits.delete(k);
}, 60 * 1000).unref();

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function setSessionCookie(res, token) {
  const bits = [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${SESSION_DAYS * 86400}`];
  if (SECURE) bits.push('Secure');
  res.setHeader('Set-Cookie', bits.join('; '));
}
function clearSessionCookie(res) {
  const bits = [`${COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (SECURE) bits.push('Secure');
  res.setHeader('Set-Cookie', bits.join('; '));
}

// Each account can be signed in on a limited number of devices; the oldest sign-in is dropped.
function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const t = now();
  db.prepare('INSERT INTO sessions (token_hash, user_id, created, last_seen) VALUES (?, ?, ?, ?)').run(sha(token), userId, t, t);
  const extra = db.prepare('SELECT token_hash FROM sessions WHERE user_id = ? ORDER BY last_seen DESC, created DESC LIMIT -1 OFFSET ?').all(userId, CFG.maxDevices);
  const del = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
  for (const row of extra) del.run(row.token_hash);
  setSessionCookie(res, token);
}

const findSession = db.prepare(`SELECT s.token_hash, s.last_seen, u.id, u.email, u.pro FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`);
const touchSession = db.prepare('UPDATE sessions SET last_seen = ? WHERE token_hash = ?');
const dropSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');

function loadUser(req, res, next) {
  req.user = null;
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (token) {
    const row = findSession.get(sha(token));
    if (row) {
      const age = Date.now() - Date.parse(row.last_seen);
      if (age > SESSION_DAYS * 86400 * 1000) {
        dropSession.run(row.token_hash);
      } else {
        req.user = { id: row.id, email: row.email, pro: !!row.pro, tokenHash: row.token_hash };
        if (age > 60 * 60 * 1000) touchSession.run(now(), row.token_hash);
      }
    }
  }
  next();
}
const needUser = (req, res, next) => (req.user ? next() : res.status(401).json({ error: 'Please sign in first.' }));
const needPro = (req, res, next) => (req.user && req.user.pro ? next() : res.status(403).json({ error: 'This needs Pro.' }));

// Requests that change data must come from our own site.
function sameOrigin(req, res, next) {
  const origin = req.headers.origin;
  if (origin && origin !== CFG.appUrl) return res.status(403).json({ error: 'Request blocked.' });
  next();
}

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,185}\.[^\s@]{2,63}$/;
function readCredentials(body) {
  const email = String((body && body.email) || '').trim().toLowerCase();
  const password = String((body && body.password) || '');
  if (!EMAIL_RE.test(email)) return { error: 'Please enter a valid email address.' };
  if (password.length < 8) return { error: 'Your password needs at least 8 characters.' };
  if (password.length > 200) return { error: 'That password is too long.' };
  return { email, password };
}
function cleanMissions(list) {
  if (list === undefined) return undefined;
  if (!Array.isArray(list)) return null;
  return [...new Set(list.filter((id) => typeof id === 'string' && MISSION_IDS.has(id)))];
}
function cleanCollect(obj) {
  if (obj === undefined) return undefined;
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (Object.prototype.hasOwnProperty.call(COLLECT_MAX, k) && Number.isInteger(v) && v > 0) out[k] = Math.min(v, COLLECT_MAX[k]);
  }
  return out;
}
function cleanIds(list) {
  if (!Array.isArray(list)) return null;
  const out = [...new Set(list.filter((n) => Number.isInteger(n) && n >= 0 && n < CHEAT_COUNT))];
  return out.length <= CHEAT_COUNT ? out.sort((a, b) => a - b) : null;
}

let stripe = null;
if (CFG.stripeKey) stripe = require('stripe')(CFG.stripeKey);

function grantPro(userId, checkoutId, paymentIntent, amount, currency) {
  const exists = db.prepare('SELECT status FROM payments WHERE checkout_id = ?').get(checkoutId);
  if (exists && exists.status === 'paid') return;
  if (exists) {
    db.prepare('UPDATE payments SET status = ?, payment_intent = ?, amount = ?, currency = ? WHERE checkout_id = ?').run('paid', paymentIntent, amount, currency, checkoutId);
  } else {
    db.prepare('INSERT INTO payments (checkout_id, user_id, payment_intent, amount, currency, status, created) VALUES (?, ?, ?, ?, ?, ?, ?)').run(checkoutId, userId, paymentIntent, amount, currency, 'paid', now());
  }
  db.prepare('UPDATE users SET pro = 1, pro_at = ? WHERE id = ?').run(now(), userId);
}
function revokeByPaymentIntent(paymentIntent) {
  const row = db.prepare('SELECT user_id FROM payments WHERE payment_intent = ?').get(paymentIntent);
  if (!row) return;
  db.prepare('UPDATE payments SET status = ? WHERE payment_intent = ?').run('refunded', paymentIntent);
  refreshPro(row.user_id);
}
// A user has Pro if they have a paid payment or an active gift.
function refreshPro(userId) {
  const u = db.prepare('SELECT email FROM users WHERE id = ?').get(userId);
  if (!u) return false;
  const paid = db.prepare("SELECT 1 FROM payments WHERE user_id = ? AND status = 'paid'").get(userId);
  const gift = db.prepare("SELECT 1 FROM gifts WHERE email = ? AND status = 'active'").get(u.email);
  const pro = paid || gift ? 1 : 0;
  db.prepare('UPDATE users SET pro = ?, pro_at = CASE WHEN ? = 1 THEN COALESCE(pro_at, ?) ELSE pro_at END WHERE id = ?').run(pro, pro, now(), userId);
  return !!pro;
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

// Stripe webhook needs the raw body, so it is registered before the JSON parser.
app.post('/api/stripe/webhook', express.raw({ type: 'application/json', limit: '1mb' }), (req, res) => {
  if (!stripe || !CFG.stripeWebhookSecret) return res.status(503).send('Payments are not set up.');
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], CFG.stripeWebhookSecret);
  } catch (e) {
    return res.status(400).send('Bad signature.');
  }
  try {
    const obj = event.data.object;
    if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
      const userId = Number(obj.metadata && obj.metadata.user_id);
      if (obj.payment_status === 'paid' && Number.isInteger(userId) && db.prepare('SELECT 1 FROM users WHERE id = ?').get(userId)) {
        grantPro(userId, obj.id, obj.payment_intent || null, obj.amount_total, obj.currency);
      }
    } else if (event.type === 'charge.refunded' && obj.refunded && obj.payment_intent) {
      revokeByPaymentIntent(obj.payment_intent);
    }
  } catch (e) {
    console.error('Webhook handling failed', e);
    return res.status(500).send('Error.');
  }
  res.json({ received: true });
});

app.use(express.json({ limit: '20kb' }));
// Account and admin answers must never be cached by browsers or proxies.
app.use('/api', (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });
app.use(loadUser);

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.get('/api/config', (req, res) => {
  res.json({
    priceLabel: CFG.priceLabel, wasLabel: CFG.wasLabel, payments: !!(stripe && CFG.stripePriceId), maxDevices: CFG.maxDevices,
    // Presence checks only: never expose the values themselves.
    setup: {
      secretKey: CFG.stripeKey ? CFG.stripeKey.slice(0, 8) : false,
      priceId: CFG.stripePriceId.startsWith('price_'),
      webhookSecret: CFG.stripeWebhookSecret.startsWith('whsec_'),
      appUrl: CFG.appUrl,
    },
  });
});

app.get('/api/me', (req, res) => {
  res.json({ user: req.user ? { email: req.user.email, pro: req.user.pro, admin: CFG.adminEmails.includes(req.user.email) } : null });
});

app.post('/api/signup', sameOrigin, (req, res) => {
  if (limited('auth:' + req.ip)) return res.status(429).json({ error: 'Too many attempts. Please wait a few minutes.' });
  const c = readCredentials(req.body);
  if (c.error) return res.status(400).json({ error: c.error });
  if (req.body.adult !== true) return res.status(400).json({ error: 'Please confirm you are 18 or over.' });
  if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(c.email)) {
    return res.status(409).json({ error: 'There is already an account with that email. Please sign in.' });
  }
  const info = db.prepare('INSERT INTO users (email, pass, created) VALUES (?, ?, ?)').run(c.email, hashPassword(c.password), now());
  const id = Number(info.lastInsertRowid);
  db.prepare('INSERT INTO progress (user_id, updated) VALUES (?, ?)').run(id, now());
  db.prepare("UPDATE gifts SET claimed = ? WHERE email = ? AND status = 'active' AND claimed IS NULL").run(now(), c.email);
  const pro = refreshPro(id);
  startSession(res, id);
  res.status(201).json({ user: { email: c.email, pro, admin: CFG.adminEmails.includes(c.email) } });
});

app.post('/api/login', sameOrigin, (req, res) => {
  const c = readCredentials(req.body);
  if (c.error) return res.status(400).json({ error: 'Email or password is not right.' });
  if (limited('auth:' + req.ip) || limited('login:' + c.email, 8)) {
    return res.status(429).json({ error: 'Too many attempts. Please wait a few minutes.' });
  }
  const u = db.prepare('SELECT id, email, pass, pro FROM users WHERE email = ?').get(c.email);
  const ok = checkPassword(c.password, u ? u.pass : DUMMY_HASH);
  if (!u || !ok) return res.status(401).json({ error: 'Email or password is not right.' });
  startSession(res, u.id);
  res.json({ user: { email: u.email, pro: !!u.pro, admin: CFG.adminEmails.includes(u.email) } });
});

app.post('/api/logout', sameOrigin, (req, res) => {
  if (req.user) dropSession.run(req.user.tokenHash);
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/progress', needUser, needPro, (req, res) => {
  const row = db.prepare('SELECT un, fav, missions, collect, updated FROM progress WHERE user_id = ?').get(req.user.id);
  res.json(row
    ? { un: JSON.parse(row.un), fav: JSON.parse(row.fav), missions: JSON.parse(row.missions), collect: JSON.parse(row.collect), updated: row.updated }
    : { un: [], fav: [], missions: [], collect: {}, updated: null });
});

app.get('/api/game', needUser, needPro, (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store');
  res.json(GAME);
});

app.put('/api/progress', sameOrigin, needUser, needPro, (req, res) => {
  const un = cleanIds(req.body && req.body.un);
  const fav = cleanIds(req.body && req.body.fav);
  const missions = cleanMissions(req.body && req.body.missions);
  const collect = cleanCollect(req.body && req.body.collect);
  if (!un || !fav || missions === null || collect === null) return res.status(400).json({ error: 'Progress data was not valid.' });
  const t = now();
  const old = db.prepare('SELECT missions, collect FROM progress WHERE user_id = ?').get(req.user.id);
  const m = JSON.stringify(missions !== undefined ? missions : old ? JSON.parse(old.missions) : []);
  const c = JSON.stringify(collect !== undefined ? collect : old ? JSON.parse(old.collect) : {});
  db.prepare(`INSERT INTO progress (user_id, un, fav, missions, collect, updated) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET un = excluded.un, fav = excluded.fav, missions = excluded.missions, collect = excluded.collect, updated = excluded.updated`)
    .run(req.user.id, JSON.stringify(un), JSON.stringify(fav), m, c, t);
  res.json({ ok: true, updated: t });
});

const CONSENT_TEXT = 'I want Pro unlocked straight away. I understand that once it is unlocked I lose my 14-day right to cancel.';

app.post('/api/checkout', sameOrigin, needUser, async (req, res) => {
  if (!stripe || !CFG.stripePriceId) return res.status(503).json({ error: 'Payments are not switched on yet.' });
  if (req.user.pro) return res.status(409).json({ error: 'You already have Pro.' });
  if (!req.body || req.body.consent !== true) return res.status(400).json({ error: 'Please tick the box to confirm you want Pro straight away.' });
  if (limited('checkout:' + req.user.id, 10, 60 * 60 * 1000)) return res.status(429).json({ error: 'Too many attempts. Please try again later.' });
  try {
    db.prepare('INSERT INTO consents (user_id, text, created) VALUES (?, ?, ?)').run(req.user.id, CONSENT_TEXT, now());
    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      line_items: [{ price: CFG.stripePriceId, quantity: 1 }],
      customer_email: req.user.email,
      client_reference_id: String(req.user.id),
      metadata: { user_id: String(req.user.id), product: 'mard-gta6-pro' },
      success_url: `${CFG.appUrl}/?paid=1`,
      cancel_url: `${CFG.appUrl}/?cancelled=1`,
    });
    db.prepare('INSERT OR IGNORE INTO payments (checkout_id, user_id, status, created) VALUES (?, ?, ?, ?)').run(session.id, req.user.id, 'started', now());
    res.json({ url: session.url });
  } catch (e) {
    console.error('Checkout failed', e.message);
    res.status(502).json({ error: 'We could not start the payment. Please try again.' });
  }
});

// ---- Admin: only signed-in accounts listed in ADMIN_EMAILS. Others get a plain 404.
function needAdmin(req, res, next) {
  if (req.user && CFG.adminEmails.includes(req.user.email)) return next();
  res.status(404).json({ error: 'Not found.' });
}
function userSummary(email) {
  const u = db.prepare('SELECT id, email, pro, pro_at, created FROM users WHERE email = ?').get(email);
  const gifts = db.prepare('SELECT id, note, by_admin, status, created, claimed, revoked FROM gifts WHERE email = ? ORDER BY id DESC').all(email);
  if (!u) return { email, account: false, pro: false, paid: false, gifts };
  const paid = !!db.prepare("SELECT 1 FROM payments WHERE user_id = ? AND status = 'paid'").get(u.id);
  const devices = db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(u.id).n;
  return { email, account: true, pro: !!u.pro, paid, joined: u.created, devices, gifts };
}

app.get('/api/admin/overview', needAdmin, (req, res) => {
  const one = (sql) => db.prepare(sql).get().n;
  res.json({
    totals: {
      accounts: one('SELECT COUNT(*) AS n FROM users'),
      pro: one('SELECT COUNT(*) AS n FROM users WHERE pro = 1'),
      paid: one("SELECT COUNT(DISTINCT user_id) AS n FROM payments WHERE status = 'paid'"),
      gifted: one("SELECT COUNT(*) AS n FROM gifts WHERE status = 'active'"),
      waiting: one("SELECT COUNT(*) AS n FROM gifts g WHERE status = 'active' AND NOT EXISTS (SELECT 1 FROM users u WHERE u.email = g.email)"),
    },
    gifts: db.prepare(`SELECT g.id, g.email, g.note, g.by_admin, g.status, g.created, g.revoked,
      EXISTS (SELECT 1 FROM users u WHERE u.email = g.email) AS has_account FROM gifts g ORDER BY g.id DESC LIMIT 200`).all()
      .map((g) => ({ ...g, has_account: !!g.has_account })),
  });
});

app.get('/api/admin/accounts', needAdmin, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase().slice(0, 100);
  const rows = db.prepare(`SELECT u.email, u.pro, u.created,
      EXISTS (SELECT 1 FROM payments p WHERE p.user_id = u.id AND p.status = 'paid') AS paid,
      EXISTS (SELECT 1 FROM gifts g WHERE g.email = u.email AND g.status = 'active') AS gifted,
      (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id) AS devices
    FROM users u WHERE u.email LIKE ? ESCAPE '\\' ORDER BY u.created DESC LIMIT 500`)
    .all('%' + q.replace(/[\\%_]/g, (c) => '\\' + c) + '%');
  res.json({ accounts: rows.map((r) => ({ email: r.email, pro: !!r.pro, paid: !!r.paid, gifted: !!r.gifted, joined: r.created, devices: r.devices, admin: CFG.adminEmails.includes(r.email) })) });
});

app.get('/api/admin/user', needAdmin, (req, res) => {
  const email = String(req.query.email || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email address.' });
  res.json(userSummary(email));
});

app.post('/api/admin/gift', sameOrigin, needAdmin, (req, res) => {
  const email = String((req.body && req.body.email) || '').trim().toLowerCase();
  const note = String((req.body && req.body.note) || '').trim().slice(0, 200);
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email address.' });
  if (db.prepare("SELECT 1 FROM gifts WHERE email = ? AND status = 'active'").get(email)) {
    return res.status(409).json({ error: 'This email already has an active gift.' });
  }
  const u = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  db.prepare('INSERT INTO gifts (email, note, by_admin, status, created, claimed) VALUES (?, ?, ?, ?, ?, ?)').run(email, note || null, req.user.email, 'active', now(), u ? now() : null);
  if (u) refreshPro(u.id);
  res.status(201).json({ ok: true, message: u ? 'Pro gifted. It is active on their account now.' : 'Pro gifted. It will switch on as soon as they create an account with this email.', user: userSummary(email) });
});

app.post('/api/admin/revoke', sameOrigin, needAdmin, (req, res) => {
  const email = String((req.body && req.body.email) || '').trim().toLowerCase();
  const info = db.prepare("UPDATE gifts SET status = 'revoked', revoked = ?, revoked_by = ? WHERE email = ? AND status = 'active'").run(now(), req.user.email, email);
  if (!info.changes) return res.status(404).json({ error: 'There is no active gift for this email.' });
  const u = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  const pro = u ? refreshPro(u.id) : false;
  res.json({ ok: true, message: pro ? 'Gift removed. They keep Pro because they also paid for it.' : 'Gift removed. They no longer have Pro.', user: userSummary(email) });
});

// Delete an account. Payment records are kept without the email, as tax law requires.
app.post('/api/admin/delete', sameOrigin, needAdmin, (req, res) => {
  const email = String((req.body && req.body.email) || '').trim().toLowerCase();
  const confirm = String((req.body && req.body.confirm) || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email address.' });
  if (confirm !== email) return res.status(400).json({ error: 'Type the email address exactly to confirm.' });
  const u = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  const giftCount = db.prepare('SELECT COUNT(*) AS n FROM gifts WHERE email = ?').get(email).n;
  if (!u && !giftCount) return res.status(404).json({ error: 'There is no account or gift for this email.' });
  const t = now();
  db.exec('BEGIN');
  try {
    if (u) {
      db.prepare(`INSERT OR REPLACE INTO payment_records (checkout_id, payment_intent, amount, currency, status, created, account_deleted)
        SELECT checkout_id, payment_intent, amount, currency, status, created, ? FROM payments WHERE user_id = ? AND status != 'started'`).run(t, u.id);
      db.prepare('DELETE FROM users WHERE id = ?').run(u.id);
    }
    db.prepare('DELETE FROM gifts WHERE email = ?').run(email);
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    console.error('Delete failed', e);
    return res.status(500).json({ error: 'Could not delete the account. Nothing was changed.' });
  }
  const self = req.user.email === email;
  if (self) clearSessionCookie(res);
  res.json({ ok: true, self, message: (u ? 'Account deleted' : 'Gift deleted') + (self ? '. That was your own account, so you are now signed out.' : '.') });
});

app.get(['/admin', '/admin/'], (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.sendFile(path.join(__dirname, 'views', 'admin.html'));
});

app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], maxAge: '5m' }));
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

if (require.main === module) {
  app.listen(CFG.port, () => console.log(`MAR-D GTA6 Pro listening on ${CFG.port}`));
}
module.exports = { app, db, CFG };
