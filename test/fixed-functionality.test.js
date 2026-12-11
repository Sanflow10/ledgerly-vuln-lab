'use strict';
// The fixes must not break normal use. These run against the fixed build only.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startLab, api, login } = require('../exploits/lib');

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

test('fixed build: tokens with edited claims (role, expiry) are rejected', async (t) => {
  const lab = await startLab('fixed');
  t.after(() => lab.close());
  const { prod } = lab;

  const bob = await login(prod, 'bob@acme.test', 'bob-Pass-2026');
  const [h, p, s] = bob.split('.');
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
  const tampered = Buffer.from(JSON.stringify({ ...claims, role: 'admin' })).toString('base64url');
  assert.equal((await api(prod, 'GET', '/api/me', { token: `${h}.${tampered}.${s}` })).status, 401);

  const expired = Buffer.from(JSON.stringify({ ...claims, exp: 1 })).toString('base64url');
  assert.equal((await api(prod, 'GET', '/api/me', { token: `${h}.${expired}.${s}` })).status, 401);
});
