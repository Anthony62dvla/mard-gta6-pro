'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mard-'));
process.env.DATA_DIR = dir;
process.env.APP_URL = 'http://localhost:3999';
process.env.STRIPE_SECRET_KEY = 'sk_test_dummy';
process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_secret';
process.env.STRIPE_PRICE_ID = 'price_test';
const { app, db } = require('../server.js');
const Stripe = require('stripe');
const stripe = Stripe('sk_test_dummy');

let server, base;
before(() => new Promise((r) => { server = app.listen(0, () => { base = 'http://127.0.0.1:' + server.address().port; r(); }); }));
after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });

function jar() {
  let cookie = '';
  return async (p, body, method) => {
    const headers = { Origin: 'http://localhost:3999' };
    if (body) headers['Content-Type'] = 'application/json';
    if (cookie) headers.Cookie = cookie;
    const r = await fetch(base + p, { method: method || (body ? 'POST' : 'GET'), headers, body: body ? JSON.stringify(body) : undefined });
    const sc = r.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    let j = null; try { j = await r.json(); } catch (e) {}
    return { status: r.status, body: j };
  };
}

test('free user flow, Pro gating, payment, sync and device limit', async () => {
  const a = jar();
  assert.equal((await a('/api/me')).body.user, null);
  assert.equal((await a('/api/signup', { email: 'x@y.co', password: 'short', adult: true })).status, 400);
  assert.equal((await a('/api/signup', { email: 'lane@example.co.uk', password: 'longenough1' })).status, 400, 'needs adult');
  const s = await a('/api/signup', { email: 'Lane@Example.co.uk', password: 'longenough1', adult: true });
  assert.equal(s.status, 201);
  assert.equal(s.body.user.email, 'lane@example.co.uk');
  assert.equal((await a('/api/signup', { email: 'lane@example.co.uk', password: 'longenough1', adult: true })).status, 409);
  assert.equal((await a('/api/progress')).status, 403, 'free user cannot read progress');
  assert.equal((await a('/api/progress', { un: [1], fav: [] }, 'PUT')).status, 403);
  assert.equal((await a('/api/checkout', { consent: false })).status, 400, 'consent required');

  // Wrong password and unknown account give the same message.
  const b = jar();
  const w1 = await b('/api/login', { email: 'lane@example.co.uk', password: 'wrongpass1' });
  const w2 = await b('/api/login', { email: 'nobody@example.co.uk', password: 'wrongpass1' });
  assert.equal(w1.status, 401); assert.equal(w1.body.error, w2.body.error);

  // Webhook: bad signature rejected, good one grants Pro, replay is harmless.
  const uid = db.prepare('SELECT id FROM users WHERE email = ?').get('lane@example.co.uk').id;
  const event = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed', data: { object: { id: 'cs_test_1', payment_status: 'paid', payment_intent: 'pi_1', amount_total: 399, currency: 'gbp', metadata: { user_id: String(uid) } } } });
  const bad = await fetch(base + '/api/stripe/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Stripe-Signature': 't=1,v1=bad' }, body: event });
  assert.equal(bad.status, 400);
  const sig = stripe.webhooks.generateTestHeaderString({ payload: event, secret: 'whsec_test_secret' });
  for (let i = 0; i < 2; i++) {
    const ok = await fetch(base + '/api/stripe/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Stripe-Signature': sig }, body: event });
    assert.equal(ok.status, 200);
  }
  assert.equal((await a('/api/me')).body.user.pro, true);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM payments').get().n, 1);
  assert.equal((await a('/api/checkout', { consent: true })).status, 409, 'already Pro');

  // Progress sync, with junk filtered out.
  assert.equal((await a('/api/progress', { un: [3, 3, 1, 99, -1, 'x'], fav: [2] }, 'PUT')).status, 200);
  const g = await a('/api/progress');
  assert.deepEqual(g.body.un, [1, 3]); assert.deepEqual(g.body.fav, [2]);
  assert.equal((await a('/api/progress', { un: 'nope', fav: [] }, 'PUT')).status, 400);

  // Cross-site request blocked.
  const cross = await fetch(base + '/api/logout', { method: 'POST', headers: { Origin: 'https://evil.example' } });
  assert.equal(cross.status, 403);

  // Device limit: three more sign-ins push out the first session.
  for (let i = 0; i < 3; i++) assert.equal((await jar()('/api/login', { email: 'lane@example.co.uk', password: 'longenough1' })).status, 200);
  assert.equal((await a('/api/me')).body.user, null, 'oldest device signed out');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM sessions WHERE user_id = ?').get(uid).n, 3);

  // Refund removes Pro.
  const refund = JSON.stringify({ id: 'evt_2', type: 'charge.refunded', data: { object: { id: 'ch_1', refunded: true, payment_intent: 'pi_1' } } });
  const rs = stripe.webhooks.generateTestHeaderString({ payload: refund, secret: 'whsec_test_secret' });
  assert.equal((await fetch(base + '/api/stripe/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Stripe-Signature': rs }, body: refund })).status, 200);
  assert.equal(db.prepare('SELECT pro FROM users WHERE id = ?').get(uid).pro, 0);

  // Pages are served.
  for (const p of ['/', '/privacy', '/terms']) assert.equal((await fetch(base + p)).status, 200, p);
  const cfg = await (await fetch(base + '/api/config')).json();
  assert.equal(cfg.payments, true); assert.equal(cfg.priceLabel, '£3.99');
});
