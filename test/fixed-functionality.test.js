'use strict';
// The fixes must not break normal use. These run against the fixed build only.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { startLab, api, login, b64json, md5 } = require('../exploits/lib');
const tokens = require('../src/tokens');

test('fixed build: normal flows still work', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const { prod } = lab;

  const alice = await login(prod, 'alice@acme.test', 'alice-Pass-2026');
  assert.ok(alice, 'alice can log in');

  const list = await api(prod, 'GET', '/api/invoices', { token: alice });
  assert.equal(list.status, 200);
  assert.ok(list.body.every((i) => i.orgId === 'org_acme'));

  const own = await api(prod, 'GET', '/api/invoices/inv_1001', { token: alice });
  assert.equal(own.status, 200);

  const summary = await api(prod, 'GET', '/api/orgs/org_acme/reports/summary', { token: alice });
  assert.equal(summary.status, 200);
  assert.equal(summary.body.revenue, 48200);

  const promote = await api(prod, 'POST', '/api/orgs/org_acme/members/u_bob/role', { token: alice, body: { role: 'admin' } });
  assert.equal(promote.status, 200, 'an org admin can still change roles in their own org');

  // Demoting alice takes effect immediately, even on her existing token.
  const carol = await login(prod, 'carol@globex.test', 'carol-Pass-2026');
  const crossTenant = await api(prod, 'POST', '/api/orgs/org_acme/members/u_alice/role', { token: carol, body: { role: 'member' } });
  assert.equal(crossTenant.status, 403, 'an admin of another org cannot');
  const bob = await login(prod, 'bob@acme.test', 'bob-Pass-2026');
  await api(prod, 'POST', '/api/orgs/org_acme/members/u_alice/role', { token: bob, body: { role: 'member' } });
  const after = await api(prod, 'GET', '/api/orgs/org_acme/reports/summary', { token: alice });
  assert.equal(after.status, 403, 'role changes apply to tokens already issued');
});

test('fixed build: password reset works once, through the emailed token', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const { prod, prodApp } = lab;

  const req = await api(prod, 'POST', '/api/password-reset/request', { body: { email: 'bob@acme.test' } });
  assert.equal(req.status, 200);
  const mail = prodApp.locals.store.outbox.at(-1);
  assert.equal(mail.to, 'bob@acme.test');

  const body = { token: mail.token, newPassword: 'bob-New-Pass-2026' };
  assert.equal((await api(prod, 'POST', '/api/password-reset/confirm', { body })).status, 200);
  assert.ok(await login(prod, 'bob@acme.test', 'bob-New-Pass-2026'));
  assert.equal((await api(prod, 'POST', '/api/password-reset/confirm', { body })).status, 400, 'token is single use');
});

test('fixed build: a password reset ends sessions opened before it', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const { prod, prodApp } = lab;
  const me = (token) => api(prod, 'GET', '/api/me', { token }).then((r) => r.status);

  const stolen = await login(prod, 'bob@acme.test', 'bob-Pass-2026');
  assert.equal(await me(stolen), 200, 'control: the session works before the reset');

  await api(prod, 'POST', '/api/password-reset/request', { body: { email: 'bob@acme.test' } });
  const { token } = prodApp.locals.store.outbox.at(-1);
  const r = await api(prod, 'POST', '/api/password-reset/confirm', { body: { token, newPassword: 'bob-New-Pass-2026' } });
  assert.equal(r.status, 200);

  assert.equal(await me(stolen), 401, 'a token issued before the reset no longer works');
  assert.equal(await me(await login(prod, 'bob@acme.test', 'bob-New-Pass-2026')), 200, 'a new login works');
});

test('fixed build: password reset tokens expire after 15 minutes', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const { prod, prodApp } = lab;

  await api(prod, 'POST', '/api/password-reset/request', { body: { email: 'bob@acme.test' } });
  const { token } = prodApp.locals.store.outbox.at(-1);
  for (const entry of prodApp.locals.store.resets.values()) entry.expires = Date.now() - 1; // 15 minutes later
  const r = await api(prod, 'POST', '/api/password-reset/confirm', { body: { token, newPassword: 'bob-New-Pass-2026' } });
  assert.equal(r.status, 400, 'an expired reset token is refused');
});

// These tokens carry a valid signature, so only the claim checks can reject them.
test('fixed build: correctly signed tokens are still checked for expiry, audience and algorithm', async (t) => {
  const secret = 'known-test-secret';
  const lab = await startLab('fixed', { secret });
  t.after(() => lab.close());
  const { prod } = lab;
  const me = (token) => api(prod, 'GET', '/api/me', { token }).then((r) => r.status);
  const claims = { sub: 'u_bob', email: 'bob@acme.test', org: 'org_acme', role: 'member' };

  assert.equal(await me(tokens.sign({ ...claims, aud: 'production' }, secret)), 200, 'control: a good token works');
  assert.equal(await me(tokens.sign({ ...claims, aud: 'production' }, secret, -60)), 401, 'expired');
  assert.equal(await me(tokens.sign({ ...claims, aud: 'staging' }, secret)), 401, 'wrong audience');

  // Same HMAC, but the header claims another algorithm.
  const good = tokens.sign({ ...claims, aud: 'production' }, secret);
  const body = good.split('.')[1];
  const header = b64json({ alg: 'HS512', typ: 'JWT' });
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  assert.equal(await me(`${header}.${body}.${sig}`), 401, 'unexpected algorithm');
});

// Builds a token by hand, signed with HS256, with any header and claims.
const signRaw = (header, payload, secret) => {
  const h = b64json(header);
  const p = b64json(payload);
  return `${h}.${p}.${crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url')}`;
};

test('fixed build: malformed, tampered and incomplete tokens are refused', async (t) => {
  const secret = 'known-test-secret';
  const lab = await startLab('fixed', { secret });
  t.after(() => lab.close());
  const { prod } = lab;
  const me = (token) => api(prod, 'GET', '/api/me', { token }).then((r) => r.status);
  const hs256 = { alg: 'HS256', typ: 'JWT' };
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const claims = { sub: 'u_bob', email: 'bob@acme.test', org: 'org_acme', role: 'member', aud: 'production' };

  assert.equal(await me(signRaw(hs256, { ...claims, exp }, secret)), 200, 'control: a hand-built token works');

  const good = tokens.sign(claims, secret);
  assert.equal(await me(`${good}.x`), 401, 'a fourth part is refused');

  const [h, , s] = good.split('.');
  const edited = b64json({ ...claims, role: 'admin', exp });
  assert.equal(await me(`${h}.${edited}.${s}`), 401, 'edited claims break the signature');
  assert.equal(await me(tokens.sign(claims, 'some-other-secret')), 401, 'another secret is refused');

  assert.equal(await me(signRaw({ alg: 'HS256', typ: 'XYZ' }, { ...claims, exp }, secret)), 401, 'unexpected type');
  assert.equal(await me(signRaw(hs256, claims, secret)), 401, 'a token with no expiry is refused');
  assert.equal(await me(signRaw(hs256, { ...claims, sub: 'u_ghost', exp }, secret)), 401, 'a user who does not exist is refused');
});

test('fixed build: with no secret configured, the old shared default no longer works', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const claims = { sub: 'u_alice', email: 'alice@acme.test', org: 'org_acme', role: 'admin', aud: 'production' };
  const forged = tokens.sign(claims, 'ledgerly-dev-secret');
  assert.equal((await api(lab.prod, 'GET', '/api/me', { token: forged })).status, 401);
});

test('fixed build: an issued reset token cannot be guessed', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const { prod } = lab;
  await api(prod, 'POST', '/api/password-reset/request', { body: { email: 'alice@acme.test' } });
  const minute = Math.floor(Date.now() / 60000);
  for (const m of [minute, minute - 1]) {
    const guess = md5(`alice@acme.test:${m}`).slice(0, 12);
    const r = await api(prod, 'POST', '/api/password-reset/confirm', {
      body: { email: 'alice@acme.test', token: guess, newPassword: 'attacker-owns-this-1' },
    });
    assert.equal(r.status, 400, 'the md5(email:minute) guess is refused even after a real request');
  }
});
