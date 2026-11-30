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
CREATE TABLE IF NOT EXISTS consents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  created TEXT NOT NULL
);
`);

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
  db.prepare('UPDATE users SET pro = 0 WHERE id = ?').run(row.user_id);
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
  res.json({ user: req.user ? { email: req.user.email, pro: req.user.pro } : null });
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
  startSession(res, id);
  res.status(201).json({ user: { email: c.email, pro: false } });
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
  res.json({ user: { email: u.email, pro: !!u.pro } });
});

app.post('/api/logout', sameOrigin, (req, res) => {
  if (req.user) dropSession.run(req.user.tokenHash);
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/progress', needUser, needPro, (req, res) => {
  const row = db.prepare('SELECT un, fav, updated FROM progress WHERE user_id = ?').get(req.user.id);
  res.json(row ? { un: JSON.parse(row.un), fav: JSON.parse(row.fav), updated: row.updated } : { un: [], fav: [], updated: null });
});

app.put('/api/progress', sameOrigin, needUser, needPro, (req, res) => {
  const un = cleanIds(req.body && req.body.un);
  const fav = cleanIds(req.body && req.body.fav);
  if (!un || !fav) return res.status(400).json({ error: 'Progress data was not valid.' });
  const t = now();
  db.prepare(`INSERT INTO progress (user_id, un, fav, updated) VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET un = excluded.un, fav = excluded.fav, updated = excluded.updated`).run(req.user.id, JSON.stringify(un), JSON.stringify(fav), t);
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

app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], maxAge: '5m' }));
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

if (require.main === module) {
  app.listen(CFG.port, () => console.log(`MAR-D GTA6 Pro listening on ${CFG.port}`));
}
module.exports = { app, db, CFG };
