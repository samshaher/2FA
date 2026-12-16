'use strict';
const test = require('node:test');
const assert = require('node:assert');
const T = require('../lib/totp');
const C = require('../lib/crypto');
const server = require('../dev');

let base;
test.before(() => new Promise((r) => server.listen(0, () => { base = 'http://127.0.0.1:' + server.address().port; r(); })));
test.after(() => server.close());

function client() {
  let cookie = '';
  return async (action, body) => {
    const method = ['me', 'audit', 'inspect'].includes(action) ? 'GET' : 'POST';
    const r = await fetch(`${base}/api?action=${action}`, {
      method, headers: { cookie, 'content-type': 'application/json' },
      body: method === 'POST' ? JSON.stringify(body || {}) : undefined,
    });
    const set = r.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: r.status, ...await r.json() };
  };
}
const codeFor = (secret, offset = 0) => T.hotp(T.base32Decode(secret), T.stepAt() + offset);
const wrong = (secret) => {
  const valid = [-2, -1, 0, 1, 2].map((d) => codeFor(secret, d));
  return ['000000', '111111', '222222', '333333', '444444', '555555'].find((c) => !valid.includes(c));
};
async function enrolled(name) {
  const api = client();
  await api('register', { username: name, password: 'Passw0rd!x' });
  const { secret } = await api('setup');
  const code = codeFor(secret);
  const done = await api('enable', { code });
  return { api, secret, code, done };
}
const relog = async (name) => {
  const api = client();
  const r = await api('login', { username: name, password: 'Passw0rd!x' });
  assert.equal(r.stage, 'pending');
  return api;
};

test('RFC 6238 test vectors (SHA-1)', () => {
  const key = Buffer.from('12345678901234567890');
  for (const [time, expected] of [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'],
    [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']]) {
    assert.equal(T.hotp(key, Math.floor(time / 30), 8), expected);
  }
  assert.deepEqual(T.base32Decode(T.base32Encode(key)), key);
});

test('AES-GCM rejects a different user and tampering', () => {
  const box = C.encrypt('SECRET', 'user-a');
  assert.equal(C.decrypt(box, 'user-a'), 'SECRET');
  assert.throws(() => C.decrypt(box, 'user-b'));
  assert.throws(() => C.decrypt({ ...box, tag: box.tag.slice(0, 8) }, 'user-a'));
});

test('enrol, replay block, storage and backup codes', async () => {
  const { api, secret, code, done } = await enrolled('alice');
  assert.equal(done.stage, 'full');
  assert.equal(done.codes.length, 6);
  const stored = JSON.stringify(await api('inspect'));
  for (const s of [secret, 'Passw0rd!x', ...done.codes]) assert.ok(!stored.includes(s));

  const b = await relog('alice');
  assert.equal((await b('audit')).status, 401, 'no dashboard before 2FA');
  assert.equal((await b('verify', { code })).status, 409, 'replay');
  assert.equal((await b('verify', { code: codeFor(secret, 1) })).stage, 'full');

  const c = await relog('alice');
  assert.equal((await c('verify', { code: done.codes[0], backup: true })).stage, 'full');
  const d = await relog('alice');
  assert.equal((await d('verify', { code: done.codes[0], backup: true })).status, 401, 'single use');
  const events = (await c('audit')).entries.map((e) => e.event).join('|');
  for (const word of ['Anti-Replay', 'رمز احتياطي', 'تفعيل']) assert.ok(events.includes(word));
});

test('lockout after 3 wrong codes; password re-login does not reset it', async () => {
  const { secret } = await enrolled('bob');
  const b = await relog('bob');
  assert.equal((await b('verify', { code: wrong(secret) })).remaining, 2);
  assert.equal((await b('verify', { code: wrong(secret) })).remaining, 1);
  const c = await relog('bob');
  const third = await c('verify', { code: wrong(secret) });
  assert.equal(third.status, 429);
  assert.equal(third.retryAfter, 30);
  assert.equal((await c('verify', { code: codeFor(secret, 1) })).status, 429);
});

test('password lockout holds under parallel guessing', async () => {
  await enrolled('carol');
  const results = await Promise.all(Array.from({ length: 12 }, () =>
    client()('login', { username: 'carol', password: 'wrong-password' })));
  assert.ok(results.filter((r) => r.status === 401).length <= 2);
  assert.ok(results.every((r) => [401, 429].includes(r.status)));
  assert.equal((await client()('login', { username: 'carol', password: 'Passw0rd!x' })).status, 429);
});

test('cross-origin and unknown actions are refused; reset removes only demo', async () => {
  const bad = await fetch(base + '/api?action=logout', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json', origin: 'https://evil.example' } });
  assert.equal(bad.status, 403);
  assert.equal((await client()('constructor')).status, 404);
  const api = client();
  const demo = await api('demo');
  await api('login', demo);
  await api('reset');
  assert.equal((await client()('login', demo)).status, 401);
  assert.equal((await fetch(base + '/%2e%2e/package.json')).status, 404);
});

test('common passwords are rejected at registration', async () => {
  assert.equal((await client()('register', { username: 'dave', password: 'Password123' })).status, 400);
});
