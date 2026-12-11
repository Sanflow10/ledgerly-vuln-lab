'use strict';
// Minimal JWT (HS256) helpers. Ledgerly hand-rolled these instead of using a
// maintained library, which is where two of the findings come from.
const crypto = require('node:crypto');

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const b64json = (obj) => b64url(JSON.stringify(obj));
const fromB64json = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
const hmac = (data, secret) => crypto.createHmac('sha256', secret).update(data).digest('base64url');
const now = () => Math.floor(Date.now() / 1000);

function sign(payload, secret, ttlSeconds = 3600) {
  const header = b64json({ alg: 'HS256', typ: 'JWT' });
  const body = b64json({ ...payload, iat: now(), exp: now() + ttlSeconds });
  return `${header}.${body}.${hmac(`${header}.${body}`, secret)}`;
}

// VULNERABLE verifier (findings F-01 and F-06).
// - Accepts alg "none" so the internal billing worker can call the API
//   without a secret. Anyone else can do the same.
// - Never checks the audience, so a token minted by another environment
//   that shares the secret is accepted.
function verifyLegacy(token, secret) {
  const [h, p, s] = String(token).split('.');
  const header = fromB64json(h);
  const payload = fromB64json(p);
  if (header.alg !== 'none') {
    if (s !== hmac(`${h}.${p}`, secret)) throw new Error('bad signature');
  }
  if (payload.exp && payload.exp < now()) throw new Error('expired');
  return payload;
}

// FIXED verifier: one algorithm, constant-time comparison, required expiry,
// and the audience must match the environment that is verifying.
function verifyStrict(token, secret, audience) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('malformed');
  const [h, p, s] = parts;
  const header = fromB64json(h);
  if (header.alg !== 'HS256' || header.typ !== 'JWT') throw new Error('unexpected alg');
  const expected = Buffer.from(hmac(`${h}.${p}`, secret));
  const given = Buffer.from(s || '');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw new Error('bad signature');
  }
  const payload = fromB64json(p);
  if (typeof payload.exp !== 'number' || payload.exp < now()) throw new Error('expired');
  if (payload.aud !== audience) throw new Error('wrong audience');
  return payload;
}

module.exports = { sign, verifyLegacy, verifyStrict, b64json };
