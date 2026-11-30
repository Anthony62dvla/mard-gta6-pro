'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mard-admin-'));
process.env.DATA_DIR = dir;
process.env.APP_URL = 'http://localhost:3999';
process.env.ADMIN_EMAILS = ' Boss@Example.co.uk , other@example.co.uk';
process.env.STRIPE_SECRET_KEY = 'sk_test_dummy';
process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_secret';
process.env.STRIPE_PRICE_ID = 'price_test';
const { app, db } = require('../server.js');
const stripe = require('stripe')('sk_test_dummy');

let server, base;
before(() => new Promise((r) => { server = app.listen(0, () => { base = 'http://127.0.0.1:' + server.address().port; r(); }); }));
after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });

function jar() {
  let cookie = '';
  return async (p, body) => {
    const headers = { Origin: 'http://localhost:3999' };
    if (body) headers['Content-Type'] = 'application/json';
    if (cookie) headers.Cookie = cookie;
    const r = await fetch(base + p, { method: body ? 'POST' : 'GET', headers, body: body ? JSON.stringify(body) : undefined });
    const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
    let j = null; try { j = await r.json(); } catch (e) {}
    return { status: r.status, body: j };
  };
}
async function hook(obj, type) {
  const payload = JSON.stringify({ id: 'evt_' + Math.random(), type, data: { object: obj } });
  const sig = stripe.webhooks.generateTestHeaderString({ payload, secret: 'whsec_test_secret' });
  return fetch(base + '/api/stripe/webhook', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Stripe-Signature': sig }, body: payload });
}

test('admin gifting', async () => {
  const boss = jar(), player = jar(), stranger = jar();
  // Signed-out and non-admin users cannot use admin endpoints.
  assert.equal((await stranger('/api/admin/overview')).status, 404);
  await player('/api/signup', { email: 'player@example.co.uk', password: 'password123', adult: true });
  assert.equal((await player('/api/admin/overview')).status, 404);
  assert.equal((await player('/api/admin/gift', { email: 'player@example.co.uk' })).status, 404);
  assert.equal((await player('/api/me')).body.user.admin, false);

  const s = await boss('/api/signup', { email: 'boss@example.co.uk', password: 'password123', adult: true });
  assert.equal(s.body.user.admin, true);
  assert.equal((await fetch(base + '/admin')).status, 200, 'page shell served');

  // Gift to an existing account switches Pro on straight away.
  const g1 = await boss('/api/admin/gift', { email: ' Player@Example.co.uk ', note: 'Reviewer' });
  assert.equal(g1.status, 201); assert.equal(g1.body.user.pro, true);
  assert.equal((await player('/api/me')).body.user.pro, true);
  assert.equal((await player('/api/progress')).status, 200);
  assert.equal((await boss('/api/admin/gift', { email: 'player@example.co.uk' })).status, 409, 'no double gift');

  // Gift to someone without an account waits, then applies on sign-up.
  const g2 = await boss('/api/admin/gift', { email: 'future@example.co.uk' });
  assert.match(g2.body.message, /as soon as they create an account/);
  let ov = (await boss('/api/admin/overview')).body;
  assert.equal(ov.totals.waiting, 1); assert.equal(ov.totals.gifted, 2);
  const fut = jar();
  const fs2 = await fut('/api/signup', { email: 'future@example.co.uk', password: 'password123', adult: true });
  assert.equal(fs2.body.user.pro, true);
  ov = (await boss('/api/admin/overview')).body;
  assert.equal(ov.totals.waiting, 0);

  // Revoke removes Pro.
  const r1 = await boss('/api/admin/revoke', { email: 'future@example.co.uk' });
  assert.equal(r1.status, 200); assert.equal((await fut('/api/me')).body.user.pro, false);
  assert.equal((await boss('/api/admin/revoke', { email: 'future@example.co.uk' })).status, 404);

  // Paid + gifted: revoking the gift keeps Pro; refunding the payment keeps Pro while the gift is active.
  const uid = db.prepare('SELECT id FROM users WHERE email = ?').get('player@example.co.uk').id;
  assert.equal((await hook({ id: 'cs_1', payment_status: 'paid', payment_intent: 'pi_9', amount_total: 399, currency: 'gbp', metadata: { user_id: String(uid) } }, 'checkout.session.completed')).status, 200);
  await hook({ id: 'ch_1', refunded: true, payment_intent: 'pi_9' }, 'charge.refunded');
  assert.equal((await player('/api/me')).body.user.pro, true, 'gift keeps Pro after refund');
  const r2 = await boss('/api/admin/revoke', { email: 'player@example.co.uk' });
  assert.match(r2.body.message, /no longer have Pro/);
  assert.equal((await player('/api/me')).body.user.pro, false);

  // Lookup.
  const lk = await boss('/api/admin/user?email=player@example.co.uk');
  assert.equal(lk.body.account, true); assert.equal(lk.body.gifts.length, 1);
  assert.equal((await boss('/api/admin/user?email=nope')).status, 400);
  // Cross-site gift blocked.
  const cross = await fetch(base + '/api/admin/gift', { method: 'POST', headers: { Origin: 'https://evil.example', 'Content-Type': 'application/json' }, body: '{"email":"x@y.co"}' });
  assert.equal(cross.status, 403);
});

test('admin delete account keeps anonymous payment record', async () => {
  const boss = jar(), victim = jar();
  await boss('/api/login', { email: 'boss@example.co.uk', password: 'password123' });
  await victim('/api/signup', { email: 'gone@example.co.uk', password: 'password123', adult: true });
  const uid = db.prepare('SELECT id FROM users WHERE email = ?').get('gone@example.co.uk').id;
  await hook({ id: 'cs_del', payment_status: 'paid', payment_intent: 'pi_del', amount_total: 399, currency: 'gbp', metadata: { user_id: String(uid) } }, 'checkout.session.completed');
  await boss('/api/admin/gift', { email: 'gone@example.co.uk' });
  assert.equal((await boss('/api/admin/delete', { email: 'gone@example.co.uk', confirm: 'wrong@example.co.uk' })).status, 400);
  const d = await boss('/api/admin/delete', { email: 'gone@example.co.uk', confirm: 'GONE@example.co.uk' });
  assert.equal(d.status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM users WHERE email = ?').get('gone@example.co.uk').n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM gifts WHERE email = ?').get('gone@example.co.uk').n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM sessions WHERE user_id = ?').get(uid).n, 0);
  assert.equal(db.prepare("SELECT amount FROM payment_records WHERE checkout_id = 'cs_del'").get().amount, 399);
  assert.equal((await victim('/api/me')).body.user, null, 'deleted user signed out');
  assert.equal((await boss('/api/admin/delete', { email: 'gone@example.co.uk', confirm: 'gone@example.co.uk' })).status, 404);
  // Re-sign-up starts fresh with no Pro.
  const again = await jar()('/api/signup', { email: 'gone@example.co.uk', password: 'password123', adult: true });
  assert.equal(again.body.user.pro, false);
  // Non-admin cannot delete.
  assert.equal((await victim('/api/admin/delete', { email: 'boss@example.co.uk', confirm: 'boss@example.co.uk' })).status, 404);
});

test('admin accounts list and search', async () => {
  const boss = jar(), plain = jar();
  await boss('/api/login', { email: 'boss@example.co.uk', password: 'password123' });
  await plain('/api/signup', { email: 'list_me%x@example.co.uk', password: 'password123', adult: true });
  const all = await boss('/api/admin/accounts');
  assert.equal(all.status, 200);
  assert.ok(all.body.accounts.length >= 3);
  assert.equal(all.body.accounts.find((a) => a.email === 'boss@example.co.uk').admin, true);
  const s = await boss('/api/admin/accounts?q=' + encodeURIComponent('_me%'));
  assert.deepEqual(s.body.accounts.map((a) => a.email), ['list_me%x@example.co.uk'], 'wildcards treated literally');
  assert.equal((await plain('/api/admin/accounts')).status, 404);
});
