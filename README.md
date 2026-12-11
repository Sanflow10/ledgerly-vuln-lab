# Ledgerly vulnerable lab

[![tests](https://github.com/Sanflow10/ledgerly-vuln-lab/actions/workflows/test.yml/badge.svg)](https://github.com/Sanflow10/ledgerly-vuln-lab/actions/workflows/test.yml)

> **WARNING: this application is intentionally vulnerable.**
> It contains planted authentication and authorization flaws for security
> testing practice. Run it only on your own machine. It binds to `127.0.0.1`;
> do not change that, deploy it, or expose it to a network.

Ledgerly is a small multi-tenant invoicing API (Node.js + Express, in-memory
data). Two organizations share it: **Acme Corp** and **Globex**. The lab ships
seven flaws in the login, session and access-control code, a remediated build of
the same code, and one exploit per flaw that proves both.

## Run it

Requires Node.js 20 or newer.

```bash
npm install
npm test            # 22 tests: every exploit works on the vulnerable build and fails on the fixed one
npm run mutants     # control run on unchanged code, then removes each of the 21 fix checks and confirms a test fails every time
npm run poc         # prints the evidence for each exploit (vulnerable build)
npm run poc:fixed   # same exploits against the fixed build: 0/7 succeed
npm start           # vulnerable API: production on :3000, staging on :3001
npm run start:fixed # remediated API on the same ports
```

## Test accounts

| User | Email | Password | Org | Role |
|---|---|---|---|---|
| Alice | alice@acme.test | alice-Pass-2026 | Acme Corp | admin |
| Bob | bob@acme.test | bob-Pass-2026 | Acme Corp | member |
| Carol | carol@globex.test | carol-Pass-2026 | Globex | admin |
| Mallory | mallory@globex.test | mallory-Pass-2026 | Globex | member (the attacker) |

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/api/login` | `{email, password}` returns `{token}` |
| GET | `/api/me` | current user |
| POST | `/api/password-reset/request` | `{email}`; the "email" lands in the in-memory outbox |
| POST | `/api/password-reset/confirm` | `{email, token, newPassword}` |
| GET | `/api/invoices` | invoices of your org |
| GET | `/api/invoices/:id` | one invoice |
| POST | `/api/orgs/:orgId/members/:userId/role` | `{role: "admin" \| "member"}` |
| GET | `/api/orgs/:orgId/reports/summary` | revenue totals, org admins only, cached 5 min |
| POST | `/api/debug/impersonate` | staging only: QA helper that mints a token for any user |

## Findings

| ID | Finding | Class |
|---|---|---|
| F-01 | Unsigned `alg: none` token accepted and its org/role claims trusted | Session forgery (CWE-347) |
| F-02 | Role change endpoint checks login but not permission | Missing authorization (CWE-862) |
| F-03 | Any user can read any tenant's invoice by id | IDOR / BOLA (CWE-639) |
| F-04 | Password reset token is `md5(email:minute)` | Predictable reset token (CWE-640) |
| F-05 | Report cache answers before the access check | Cache ignores grants (CWE-863) |
| F-06 | Staging tokens work in production (shared default secret, no audience check) | Cross-environment access (CWE-1188) |
| F-07 | Login and reset messages reveal which emails exist | Account enumeration (CWE-204) |

Full write-up, impact and fixes: [`report/Ledgerly-Security-Assessment.md`](report/Ledgerly-Security-Assessment.md) (PDF alongside).

## Layout

```
src/app.js         routes; every flaw and its fix is tagged F-01..F-07
src/tokens.js      hand-rolled JWT: verifyLegacy (vulnerable) and verifyStrict (fixed)
src/store.js       seed users and invoices
exploits/          one exploit per finding, plus poc.js to print evidence
test/              exploit tests for both builds, and checks that the fixes keep normal use working
scripts/           mutation-check.js: proves the tests guard every fix check
report/            sample assessment report (Markdown and PDF)
```

The fixed build is selected with `createApp({ mode: 'fixed' })`. Reading the
`if (FIXED)` branches in `src/app.js` side by side with the vulnerable code is
the quickest way to see each fix.

## License

MIT. Use it for learning and for practicing on systems you own.
