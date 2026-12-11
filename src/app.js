'use strict';
// Ledgerly: a small multi-tenant invoicing API.
//
// INTENTIONALLY VULNERABLE. Run it only on your own machine.
//
// mode "vulnerable" (default) ships the planted flaws.
// mode "fixed" turns on the remediation for every finding, so the same
// exploit scripts can show each fix working. Every branch is tagged with
// the finding id used in the audit report (F-01 ... F-07).
const crypto = require('node:crypto');
const express = require('express');
const { createStore } = require('./store');
const tokens = require('./tokens');

const LEGACY_DEFAULT_SECRET = 'ledgerly-dev-secret'; // F-06: same default in every environment
const RESET_TTL_MS = 15 * 60 * 1000;
const REPORT_TTL_MS = 5 * 60 * 1000;

function createApp(opts = {}) {
  const mode = opts.mode === 'fixed' ? 'fixed' : 'vulnerable';
  const FIXED = mode === 'fixed';
  const env = opts.env || 'production';
  // F-06 fix: no shared default. Each environment needs its own secret; if none
  // is given we generate one at boot (tokens then die on restart, which is fine).
  const secret = opts.secret || (FIXED ? crypto.randomBytes(32).toString('hex') : LEGACY_DEFAULT_SECRET);

  const store = createStore();
  const reportCache = new Map();
  const app = express();
  app.locals = Object.assign(app.locals, { store, mode, env });
  app.disable('x-powered-by');
  app.use(express.json({ limit: '10kb' }));

  const issueToken = (user) =>
    tokens.sign({ sub: user.id, email: user.email, org: user.orgId, role: user.role, aud: env, ver: user.tokenVersion || 0 }, secret);

  function requireAuth(req, res, next) {
    const match = /^Bearer (.+)$/.exec(req.get('authorization') || '');
    if (!match) return res.status(401).json({ error: 'missing token' });
    let claims;
    try {
      claims = FIXED ? tokens.verifyStrict(match[1], secret, env) : tokens.verifyLegacy(match[1], secret);
    } catch {
      return res.status(401).json({ error: 'invalid token' });
    }
    if (FIXED) {
      // F-01 fix: the token only says who you are; org and role come from the server.
      const user = store.users.get(claims.sub);
      if (!user) return res.status(401).json({ error: 'invalid token' });
      // F-04 fix: a password reset ends every session that was open before it.
      if ((claims.ver || 0) !== (user.tokenVersion || 0)) return res.status(401).json({ error: 'session ended, please log in again' });
      req.user = { id: user.id, email: user.email, orgId: user.orgId, role: user.role };
    } else {
      // F-01: identity, tenant and role are copied straight from the token.
      req.user = { id: claims.sub, email: claims.email, orgId: claims.org, role: claims.role };
    }
    next();
  }

  // ---- Authentication -----------------------------------------------------

  app.post('/api/login', (req, res) => {
    const { email, password } = req.body || {};
    const user = store.findByEmail(email);
    if (!user) {
      return res.status(401).json({ error: FIXED ? 'invalid email or password' : 'no account with that email' }); // F-07
    }
    if (!store.checkPassword(user, password)) {
      return res.status(401).json({ error: FIXED ? 'invalid email or password' : 'wrong password' }); // F-07
    }
    res.json({ token: issueToken(user) });
  });

  app.get('/api/me', requireAuth, (req, res) => res.json(req.user));

  // ---- Password reset -----------------------------------------------------

  // F-04: the "random" token is md5(email:minute), so anyone can compute it.
  const legacyResetToken = (email, minute) =>
    crypto.createHash('md5').update(`${String(email).toLowerCase()}:${minute}`).digest('hex').slice(0, 12);
  const currentMinute = () => Math.floor(Date.now() / 60000);
  const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

  app.post('/api/password-reset/request', (req, res) => {
    const user = store.findByEmail((req.body || {}).email);
    if (!user) {
      return FIXED ? res.json({ ok: true }) : res.status(404).json({ error: 'no account with that email' }); // F-07
    }
    let token;
    if (FIXED) {
      // F-04 fix: 256 random bits, stored hashed, 15 minute expiry, single use.
      token = crypto.randomBytes(32).toString('base64url');
      store.resets.set(sha256(token), { userId: user.id, expires: Date.now() + RESET_TTL_MS });
    } else {
      token = legacyResetToken(user.email, currentMinute());
    }
    store.outbox.push({ to: user.email, subject: 'Reset your Ledgerly password', token });
    res.json({ ok: true });
  });

  app.post('/api/password-reset/confirm', (req, res) => {
    const { email, token, newPassword } = req.body || {};
    if (typeof newPassword !== 'string' || newPassword.length < 12) {
      return res.status(400).json({ error: 'password must be at least 12 characters' });
    }
    let user;
    if (FIXED) {
      const key = sha256(token);
      const entry = store.resets.get(key);
      store.resets.delete(key);
      if (!entry || entry.expires < Date.now()) return res.status(400).json({ error: 'invalid or expired token' });
      user = store.users.get(entry.userId);
    } else {
      // F-04: recomputes the token instead of looking up one that was issued,
      // so no reset request is even needed. Accepts the previous minute too.
      user = store.findByEmail(email);
      const m = currentMinute();
      const valid = user && [m, m - 1].some((x) => legacyResetToken(user.email, x) === token);
      if (!valid) return res.status(400).json({ error: 'invalid or expired token' });
    }
    store.setPassword(user, newPassword);
    res.json({ ok: true });
  });

  // ---- Invoices -----------------------------------------------------------

  app.get('/api/invoices', requireAuth, (req, res) => {
    res.json(store.invoices.filter((i) => i.orgId === req.user.orgId));
  });

  app.get('/api/invoices/:id', requireAuth, (req, res) => {
    const invoice = store.invoices.find((i) => i.id === req.params.id);
    // F-03: no tenant check. Any signed-in user can read any invoice by id.
    // F-03 fix: treat other tenants' invoices as not found.
    if (!invoice || (FIXED && invoice.orgId !== req.user.orgId)) {
      return res.status(404).json({ error: 'not found' });
    }
    res.json(invoice);
  });

  // ---- Organization membership --------------------------------------------

  app.post('/api/orgs/:orgId/members/:userId/role', requireAuth, (req, res) => {
    const { orgId, userId } = req.params;
    const { role } = req.body || {};
    if (!['admin', 'member'].includes(role)) return res.status(400).json({ error: 'role must be admin or member' });
    // F-02: authentication is checked, authorization is not. Any user can change
    // any role in any organization, including their own.
    if (FIXED && (req.user.orgId !== orgId || req.user.role !== 'admin')) {
      return res.status(403).json({ error: 'forbidden' }); // F-02 fix
    }
    const target = store.users.get(userId);
    if (!target || target.orgId !== orgId) return res.status(404).json({ error: 'not found' });
    target.role = role;
    res.json({ id: target.id, orgId, role: target.role });
  });

  // ---- Reports --------------------------------------------------------------

  function buildSummary(orgId) {
    const totals = { paid: 0, open: 0, overdue: 0 };
    for (const i of store.invoices) if (i.orgId === orgId) totals[i.status] += i.amount;
    return { orgId, totals, revenue: totals.paid, generatedAt: new Date().toISOString() };
  }

  app.get('/api/orgs/:orgId/reports/summary', requireAuth, (req, res) => {
    const { orgId } = req.params;
    const allowed = req.user.orgId === orgId && req.user.role === 'admin';
    const key = `summary:${orgId}`;
    if (FIXED && !allowed) return res.status(403).json({ error: 'forbidden' }); // F-05 fix: check before the cache
    const hit = reportCache.get(key);
    if (hit && hit.expires > Date.now()) {
      // F-05 (vulnerable mode): cached answers are returned before the access check runs.
      return res.json({ ...hit.value, cached: true });
    }
    if (!allowed) return res.status(403).json({ error: 'forbidden' });
    const value = buildSummary(orgId);
    reportCache.set(key, { value, expires: Date.now() + REPORT_TTL_MS });
    res.json({ ...value, cached: false });
  });

  // ---- Staging-only QA helper ---------------------------------------------

  if (env === 'staging') {
    // Lets QA sign in as any user without a password. Acceptable on an isolated
    // staging stack; F-06 is that production accepts the tokens it mints.
    app.post('/api/debug/impersonate', (req, res) => {
      const user = store.findByEmail((req.body || {}).email);
      if (!user) return res.status(404).json({ error: 'not found' });
      res.json({ token: issueToken(user) });
    });
  }

  app.use((err, req, res, _next) => {
    res.status(err.status || 500).json({ error: err.status ? 'bad request' : 'internal error' });
  });

  return app;
}

module.exports = { createApp };
