'use strict';
// In-memory data for the lab. Every app instance gets a fresh copy.
const crypto = require('node:crypto');

const SEED_USERS = [
  { id: 'u_alice', email: 'alice@acme.test', name: 'Alice Ng', orgId: 'org_acme', role: 'admin', password: 'alice-Pass-2026' },
  { id: 'u_bob', email: 'bob@acme.test', name: 'Bob Reyes', orgId: 'org_acme', role: 'member', password: 'bob-Pass-2026' },
  { id: 'u_carol', email: 'carol@globex.test', name: 'Carol Diaz', orgId: 'org_globex', role: 'admin', password: 'carol-Pass-2026' },
  { id: 'u_mallory', email: 'mallory@globex.test', name: 'Mallory Fox', orgId: 'org_globex', role: 'member', password: 'mallory-Pass-2026' },
];

const SEED_INVOICES = [
  { id: 'inv_1001', orgId: 'org_acme', customer: 'Initech', amount: 48200, status: 'paid', notes: 'Wire to account ending 4410' },
  { id: 'inv_1002', orgId: 'org_acme', customer: 'Umbrella Ltd', amount: 12950, status: 'open', notes: 'Net 30, contact finance@umbrella.test' },
  { id: 'inv_1003', orgId: 'org_acme', customer: 'Hooli', amount: 7300, status: 'overdue', notes: 'Second reminder sent' },
  { id: 'inv_2001', orgId: 'org_globex', customer: 'Soylent', amount: 3100, status: 'paid', notes: '' },
  { id: 'inv_2002', orgId: 'org_globex', customer: 'Vandelay Industries', amount: 9900, status: 'open', notes: 'PO 7781' },
];

const hashPassword = (password, salt = crypto.randomBytes(16)) =>
  ({ salt, hash: crypto.scryptSync(password, salt, 32, { N: 1024 }) });

// Hash the seed passwords once per process so tests stay fast.
const seedHashes = new Map(SEED_USERS.map((u) => [u.id, hashPassword(u.password)]));

function createStore() {
  const users = new Map();
  for (const { password, ...u } of SEED_USERS) users.set(u.id, { ...u, ...seedHashes.get(u.id) });
  return {
    orgs: new Map([['org_acme', { id: 'org_acme', name: 'Acme Corp' }], ['org_globex', { id: 'org_globex', name: 'Globex' }]]),
    users,
    invoices: SEED_INVOICES.map((i) => ({ ...i })),
    resets: new Map(), // fixed mode only: sha256(token) -> { userId, expires }
    outbox: [], // emails the app "sent"; the lab's mail sink
    findByEmail(email) {
      const wanted = String(email || '').toLowerCase();
      return [...users.values()].find((u) => u.email === wanted);
    },
    checkPassword(user, password) {
      const { hash } = hashPassword(String(password || ''), user.salt);
      return crypto.timingSafeEqual(hash, user.hash);
    },
    setPassword(user, password) {
      Object.assign(user, hashPassword(password));
      // Bumped on every password change; the fixed build refuses tokens issued before it.
      user.tokenVersion = (user.tokenVersion || 0) + 1;
    },
  };
}

module.exports = { createStore };
