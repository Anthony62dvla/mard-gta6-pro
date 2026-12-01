'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

// Start from the database layout the live server has today (no missions or collect columns).
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mard-mis-'));
{
  const old = new DatabaseSync(path.join(dir, 'mard.db'));
  old.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, pass TEXT NOT NULL, pro INTEGER NOT NULL DEFAULT 0, pro_at TEXT, created TEXT NOT NULL);
    CREATE TABLE progress (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, un TEXT NOT NULL DEFAULT '[]', fav TEXT NOT NULL DEFAULT '[]', updated TEXT NOT NULL);
    INSERT INTO users (email, pass, pro, created) VALUES ('old@example.co.uk', 'x', 1, '2026-11-30');
    INSERT INTO progress (user_id, un, fav, updated) VALUES (1, '[1,2]', '[3]', '2026-11-30');`);
  old.close();
}
process.env.DATA_DIR = dir;
process.env.APP_URL = 'http://localhost:3999';
process.env.ADMIN_EMAILS = 'boss@example.co.uk';
const { app, db } = require('../server.js');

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
    const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
    let j = null; try { j = await r.json(); } catch (e) {}
    return { status: r.status, body: j };
  };
}

test('old database is upgraded without losing progress', () => {
  const row = db.prepare('SELECT un, fav, missions, collect FROM progress WHERE user_id = 1').get();
  assert.equal(row.un, '[1,2]'); assert.equal(row.fav, '[3]');
  assert.equal(row.missions, '[]'); assert.equal(row.collect, '{}');
});

test('mission data is Pro only and progress syncs', async () => {
  const boss = jar(), free = jar(), anon = jar();
  await free('/api/signup', { email: 'free@example.co.uk', password: 'password123', adult: true });
  assert.equal((await anon('/api/game')).status, 401);
  assert.equal((await free('/api/game')).status, 403);
  await boss('/api/signup', { email: 'boss@example.co.uk', password: 'password123', adult: true });
  await boss('/api/admin/gift', { email: 'boss@example.co.uk' });
  const g = await boss('/api/game');
  assert.equal(g.status, 200);
  assert.equal(g.body.missions.length, 91);
  assert.equal(g.body.chapters.length, 5);

  // Saving cheats only keeps missions/collectibles untouched.
  await boss('/api/progress', { un: [1], fav: [], missions: ['m1', 'm2', 'm2', 'm999', 7], collect: { cards: 3, waink: 500, nope: 2, mags: -1, girlypop: 1.5 } }, 'PUT');
  let p = (await boss('/api/progress')).body;
  assert.deepEqual(p.missions, ['m1', 'm2']);
  assert.deepEqual(p.collect, { cards: 3, waink: 108 });
  await boss('/api/progress', { un: [1, 2], fav: [4] }, 'PUT');
  p = (await boss('/api/progress')).body;
  assert.deepEqual(p.missions, ['m1', 'm2'], 'missions kept when not sent');
  assert.deepEqual(p.un, [1, 2]);
  assert.equal((await boss('/api/progress', { un: [], fav: [], missions: 'm1' }, 'PUT')).status, 400);
  assert.equal((await boss('/api/progress', { un: [], fav: [], collect: [1] }, 'PUT')).status, 400);
});
