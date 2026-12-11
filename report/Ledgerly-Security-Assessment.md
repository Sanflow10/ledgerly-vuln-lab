---
title: "Ledgerly API: Authentication and Access Control Assessment"
subtitle: "Sample report. Fictional client, lab environment."
date: "11 December 2026"
---

| | |
|---|---|
| **Client** | Ledgerly Inc. (fictional) |
| **Target** | Ledgerly REST API v1.0.0, production and staging instances |
| **Assessment type** | Grey-box review: source code plus authenticated testing |
| **Focus** | Authentication, session handling, authorization, multi-tenant isolation |
| **Engagement** | Lab exercise, December 2026 |
| **Prepared by** | Esmael, independent security researcher |
| **Status** | Final, retest complete |

> This is a sample deliverable produced against an intentionally vulnerable lab
> application (`ledgerly-vuln-lab`). Company, users and data are fictional.

# 1. Executive summary

Ledgerly's API lets any person on the internet act as any user of any customer
organization. Seven issues were found in the code that signs users in, keeps
them signed in and decides what they may see. The two rated **Critical** each,
alone, give an outside attacker full control of any customer account without a
password and without any action from the victim.

| Severity | Count | Findings |
|---|---|---|
| Critical | 2 | F-01, F-04 |
| High | 3 | F-02, F-03, F-06 |
| Medium | 1 | F-05 |
| Low | 1 | F-07 |

**What an attacker can do today**

- Sign in as an administrator of any organization by sending a token with no
  signature (F-01).
- Take over any account by computing its password reset code, which is derived
  from the email address and the current minute (F-04).
- Read every customer's invoices, including payment notes, by changing the
  number in the URL (F-03).
- Use a token from the staging environment against production (F-06).

**Business impact.** Invoices and revenue figures of every tenant are exposed,
and any tenant's administrators can be locked out or impersonated. For a
multi-tenant billing product, one customer seeing another's data is the most
damaging kind of incident.

**Remediation status.** All seven fixes were implemented by the development team
and retested on 11 December 2026. None of the attacks below work against the
fixed build, and normal use (sign-in, invoices, role changes, password reset)
still works. See section 5.

**Top three actions**

1. Replace the hand-written token code with a maintained JWT library pinned to
   one algorithm, and load roles from the database on every request (F-01, F-06).
2. Put one authorization function in front of every route that takes an
   organization or object id, and run it before any cache (F-02, F-03, F-05).
3. Issue password reset tokens from a cryptographic random source, store them
   hashed, and expire them after first use (F-04).

# 2. Scope and approach

**In scope:** all `/api/*` routes of the production instance; the staging
instance as a source of tokens and as an attacker-reachable host; the source
code of `src/` at version 1.0.0.

**Out of scope:** denial of service, infrastructure, third-party services,
social engineering.

**Accounts provided:** two organizations, each with one admin and one member.
Testing was done from the point of view of (a) an anonymous internet user and
(b) Mallory, an ordinary member of the Globex organization trying to reach Acme
Corp's data.

**Method.** The review followed OWASP ASVS 4.0.3 chapters V2 (Authentication),
V3 (Session Management) and V4 (Access Control), and the OWASP API Security Top
10 (2023). Every finding was confirmed with a working exploit script; the
scripts are delivered with this report (`exploits/findings.js`) and run as an
automated test suite against both the original and the fixed code.

**Rating.** Severity combines impact and likelihood for this product. The CVSS
3.1 base score is given for reference; where the two differ, the reason is
stated in the finding.

# 3. Findings overview

| ID | Title | Severity | CVSS 3.1 | Category |
|---|---|---|---|---|
| F-01 | Unsigned session token accepted and its claims trusted | Critical | 9.8 | API2 Broken Authentication, CWE-347 |
| F-04 | Predictable password reset token | Critical | 9.1 | API2 Broken Authentication, CWE-640 |
| F-06 | Staging tokens accepted by production | High | 9.1 | API8 Security Misconfiguration, CWE-1188 |
| F-02 | Missing authorization on role change | High | 8.3 | API5 Broken Function Level Authorization, CWE-862 |
| F-03 | Cross-tenant invoice access by id (IDOR) | High | 6.5 | API1 Broken Object Level Authorization, CWE-639 |
| F-05 | Report cache served before the access check | Medium | 5.3 | API1 Broken Object Level Authorization, CWE-863 |
| F-07 | Account enumeration in login and password reset | Low | 5.3 | API2 Broken Authentication, CWE-204 |

**Attack chain.** F-07 confirms which email addresses are customers, and F-04
then takes over any of them in one request. An attacker with a list of
likely admin addresses can own every tenant in minutes, without credentials.

# 4. Detailed findings

## F-01 Unsigned session token accepted and its claims trusted

**Severity:** Critical | **CVSS:** 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) | **Location:** `src/tokens.js` `verifyLegacy`, `src/app.js` `requireAuth`

**Description.** Ledgerly signs sessions with a hand-written JWT implementation.
The verifier skips the signature check whenever the token header says
`"alg": "none"`, a path added so an internal billing worker could call the API
without a secret. Separately, the auth middleware copies the user's
organization and role straight from the token instead of looking them up.
Together, anyone can write their own token naming any organization and the
`admin` role.

```js
if (header.alg !== 'none') {
  if (s !== hmac(`${h}.${p}`, secret)) throw new Error('bad signature');
}
...
req.user = { id: claims.sub, email: claims.email, orgId: claims.org, role: claims.role };
```

**Reproduction.**

1. Build a token with header `{"alg":"none","typ":"JWT"}`, payload
   `{"sub":"u_mallory","org":"org_acme","role":"admin","exp":<now+600>}` and
   an empty signature.
2. Send it as `Authorization: Bearer <token>` to `GET /api/me` and
   `GET /api/invoices`.

```
GET /api/me with forged token -> 200 {"id":"u_mallory","orgId":"org_acme","role":"admin"}
GET /api/invoices -> 200, 3 Acme invoices returned
```

**Impact.** Complete authentication bypass. An anonymous attacker becomes an
administrator of any tenant and can read and change everything that role
allows.

**Recommendation.**

- Use a maintained library (for example `jose` or `jsonwebtoken`) and pass an
  explicit allow-list of one algorithm (`HS256` or, better, `EdDSA`/`RS256`).
- Never accept `none`. Give internal services their own signed credentials.
- Treat the token as proof of identity only: load organization and role from
  the database on each request, so role changes and removals apply at once.
- Compare signatures in constant time and require `exp`.

**Fix applied.** `verifyStrict` accepts only `HS256`, compares with
`crypto.timingSafeEqual`, requires `exp` and `aud`, and `requireAuth` now reads
org and role from the user store. Retest: forged token returns `401`.

## F-04 Predictable password reset token

**Severity:** Critical | **CVSS:** 9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N) | **Location:** `src/app.js` password reset routes

**Description.** The reset token is the first 12 hex characters of
`md5(email + ":" + current minute)`. It contains no secret and no randomness.
The confirm endpoint also recomputes the token instead of checking one that was
actually issued, so the attacker does not even need to trigger a reset email.
Tokens for the current and previous minute are both accepted and never expire
after use.

```js
const legacyResetToken = (email, minute) =>
  crypto.createHash('md5').update(`${email}:${minute}`).digest('hex').slice(0, 12);
```

**Reproduction.**

```
computed token md5("alice@acme.test:29949330")[0:12] = 23e64c5f37f8
POST /api/password-reset/confirm {email, token, newPassword} -> 200 {"ok":true}
login as alice with attacker password -> 200
```

**Impact.** Takeover of any account, including organization admins, by anyone
who knows the email address. The victim receives no email and is simply locked
out.

**Recommendation.**

- Generate at least 128 bits with a CSPRNG (`crypto.randomBytes(32)`).
- Store only a hash of the token, bound to the user id, with a short expiry
  (15 minutes) and delete it on first use.
- Look the token up; never derive it.
- Revoke existing sessions after a password change, and rate limit the endpoint.

**Fix applied.** Random 256-bit token, stored as SHA-256, 15-minute expiry,
single use. A password reset now ends every session opened before it: each
token carries the account's session version, which goes up on every password
change. Retest: computed token returns `400`; the emailed token works once
and is rejected the second time; a token issued before the reset returns `401`
after it. Rate limiting is still open (see section 6).

## F-06 Staging tokens accepted by production

**Severity:** High | **CVSS:** 9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N) | **Location:** `src/app.js` secret default, `src/tokens.js`

**Description.** When `TOKEN_SECRET` is not set, every environment falls back
to the same hard-coded secret, `ledgerly-dev-secret`, and the verifier does not
check the token's audience. Staging exposes a QA helper,
`POST /api/debug/impersonate`, that issues a token for any user without a
password. Those tokens are valid in production.

**Reproduction.**

```
staging    POST /api/debug/impersonate {"email":"alice@acme.test"} -> 200
production GET  /api/invoices with that token                   -> 200, 3 invoices
```

**Impact.** Anyone who can reach staging can impersonate any production user.
The secret is also in the source code, so anyone with read access to the
repository can sign production tokens directly.

**Rating note.** CVSS scores this 9.1 assuming staging is reachable from the
internet, as it was during testing. Rated High rather than Critical because
restricting staging network access removes the anonymous path, though the
shared secret remains.

**Recommendation.**

- Remove default secrets; refuse to start without one. Use a different secret
  (or key pair) per environment, from a secrets manager.
- Put the environment in the `aud` claim and reject any other audience.
- Keep impersonation helpers off internet-facing hosts, and log their use.
- Rotate the current production secret, which invalidates all existing tokens.

**Fix applied.** No default secret, separate secret per environment, `aud`
checked against the running environment. Retest: the staging token returns
`401` in production, including when both environments are deliberately given
the same secret, so the audience check is proven on its own and not only the
signature. The impersonation helper stays on staging as an accepted risk, on
the condition that staging is not reachable from the internet.

## F-02 Missing authorization on role change

**Severity:** High | **CVSS:** 8.3 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L) | **Location:** `POST /api/orgs/:orgId/members/:userId/role`

**Description.** The endpoint requires a valid login but never checks that the
caller is an admin, or even a member, of the organization in the URL.

**Reproduction.**

```
bob (Acme member) POST /api/orgs/org_acme/members/u_bob/role {"role":"admin"}     -> 200
bob after new login -> role "admin"
mallory (Globex) POST /api/orgs/org_acme/members/u_alice/role {"role":"member"}   -> 200
```

**Impact.** Any user can make themselves admin of their organization, and any
user of any organization can demote another tenant's admins, locking them out
of billing and user management.

**Recommendation.** Check, server side and on every mutation, that the caller
belongs to `orgId` and holds the admin role. Centralize this in one policy
function or middleware so new routes cannot forget it. Log role changes.

**Fix applied.** The route returns `403` unless the caller is an admin of that
organization. Retest: both requests above return `403`; an Acme admin can still
change Acme roles.

## F-03 Cross-tenant invoice access by id (IDOR)

**Severity:** High | **CVSS:** 6.5 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N) | **Location:** `GET /api/invoices/:id`

**Description.** The list endpoint filters by the caller's organization, but
the single-invoice endpoint looks the invoice up by id only. Ids are
sequential (`inv_1001`, `inv_1002`, ...), so they are easy to walk.

**Reproduction.**

```
mallory (Globex) GET /api/invoices/inv_1001 .. inv_1005 -> 3 foreign invoices
  inv_1001 org_acme Initech $48200 "Wire to account ending 4410"
  inv_1002 org_acme Umbrella Ltd $12950 "Net 30, contact finance@umbrella.test"
```

**Impact.** Every tenant's invoices, customers, amounts and payment notes can
be read by any customer of the platform.

**Rating note.** CVSS rates this Medium because the attacker needs an account
and only confidentiality is affected. Rated High because accounts are
self-service and the data belongs to other paying customers.

**Recommendation.** Scope every object lookup by the caller's organization
(`WHERE id = ? AND org_id = ?`) and return `404` for objects of other tenants.
Prefer random identifiers (UUIDv4) as defense in depth, not as the fix.

**Fix applied.** Lookups are scoped to the caller's organization; other
tenants' invoices return `404`. Retest: `0` foreign invoices.

## F-05 Report cache served before the access check

**Severity:** Medium | **CVSS:** 5.3 (AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N) | **Location:** `GET /api/orgs/:orgId/reports/summary`

**Description.** The revenue summary is cached for five minutes under the key
`summary:<orgId>`. The handler returns a cache hit before it runs the
permission check, so the check only protects the first request.

```js
const hit = reportCache.get(key);
if (hit && hit.expires > Date.now()) return res.json({ ...hit.value, cached: true });
if (!allowed) return res.status(403).json({ error: 'forbidden' });
```

**Reproduction.**

```
mallory GET /api/orgs/org_acme/reports/summary (cold cache)          -> 403
alice (Acme admin) opens her dashboard; mallory asks again           -> 200 {"paid":48200,"open":12950,"overdue":7300}
```

**Impact.** Any user can read another tenant's revenue figures whenever that
tenant's admin has viewed them in the last five minutes, which for an active
customer is most of the working day. Members of the same organization also
bypass the admin-only restriction.

**Recommendation.** Authorize first, then read the cache. Where cached content
depends on permissions, include the permission scope in the key. Revoked
access must take effect at once, so never let a cache stand in for an access
decision.

**Fix applied.** The permission check runs before the cache. Retest: `403`
whether or not the cache is warm.

## F-07 Account enumeration in login and password reset

**Severity:** Low | **CVSS:** 5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N) | **Location:** `POST /api/login`, `POST /api/password-reset/request`

**Description.** Login says "no account with that email" or "wrong password",
and the reset request returns `404` for unknown emails and `200` for real ones.

```
login, real email     -> 401 {"error":"wrong password"}
login, unknown email  -> 401 {"error":"no account with that email"}
reset, real / unknown -> 200 / 404
```

**Impact.** Attackers can confirm which addresses are customers. On its own the
impact is low; combined with F-04 it selects the targets for account takeover.

**Recommendation.** Return the same message and status for both cases, and add
rate limiting per IP and per account on login and reset.

**Fix applied.** Generic message and `200` for every reset request. Retest:
responses are identical. Residual: response time still differs slightly
because the password hash runs only for known users; hashing a dummy value for
unknown users would remove it. No rate limiting was added in this round.

# 5. Retest

Retest performed on 11 December 2026 against the fixed build, using the same
exploit scripts.

| ID | Original result | Retest result | Status |
|---|---|---|---|
| F-01 | Exploited | 401 Unauthorized | Fixed |
| F-02 | Exploited | 403 Forbidden | Fixed |
| F-03 | Exploited | 404 Not Found | Fixed |
| F-04 | Exploited | 400 Bad Request | Fixed |
| F-05 | Exploited | 403 Forbidden | Fixed |
| F-06 | Exploited | 401 Unauthorized | Fixed |
| F-07 | Exploited | Identical responses | Fixed, timing residual noted |

Regression checks confirmed that admins can still manage their own
organization, the emailed reset token works exactly once and expires after 15
minutes, a reset ends sessions opened before it, role changes apply to existing
sessions, and correctly signed tokens
are still rejected when expired, missing an expiry, issued for another
environment, labeled with another algorithm, edited, malformed or issued for a
user who does not exist.

The test suite was itself checked. A script (`npm run mutants`) first runs the
tests on an unchanged copy of the code and stops unless they all pass. It then
removes each of the 21 checks listed in Appendix B, one at a time, and runs the
tests again. Every removal makes at least one test fail. A passing retest
therefore means each of those 21 checks is in place.

# 6. Recommendations beyond the findings

- Add an authorization test for every route: one request as the owner, one as
  a user of another tenant, one anonymous. The exploit suite delivered with
  this report is a starting point.
- Add rate limiting and lockout alerts on login and reset.
- Shorten session lifetime and add server-side revocation for logout. A
  password reset already ends older sessions.
- Review any other place where an internal shortcut (such as `alg: none`)
  was added for convenience.

# Appendix A. Reproducing the results

```bash
npm install
npm test            # 22 tests, all exploits proven and all fixes verified
npm run mutants     # removes each fix check in turn; a test must fail each time
npm run poc         # evidence against the original build
npm run poc:fixed   # same exploits against the fixed build
```

# Appendix B. Fix checks guarded by the tests

| Finding | Check removed by the script | Result |
|---|---|---|
| F-01 | Token must have exactly three parts | Test fails |
| F-01 | Only the HS256 algorithm is accepted | Test fails |
| F-01 | Header type must be JWT | Test fails |
| F-01 | Signature must match | Test fails |
| F-01 | Expiry claim is required | Test fails |
| F-01 | Expired tokens are refused | Test fails |
| F-01 | Organization and role are loaded from the database | Test fails |
| F-01 | Tokens for users who do not exist are refused | Test fails |
| F-02 | Role change requires the same organization | Test fails |
| F-02 | Role change requires an admin | Test fails |
| F-03 | Invoice lookup is limited to the caller's organization | Test fails |
| F-04 | Reset token is random | Test fails |
| F-04 | Reset token works only once | Test fails |
| F-04 | Reset token expires after 15 minutes | Test fails |
| F-04 | Password change raises the session version | Test fails |
| F-04 | Sessions opened before a reset are refused | Test fails |
| F-05 | Access is checked before the cache is read | Test fails |
| F-06 | Audience must match the environment | Test fails |
| F-06 | No shared default secret | Test fails |
| F-07 | Same login message for an unknown email | Test fails |
| F-07 | Same reset answer for an unknown email | Test fails |

The timing difference noted in F-07 and the missing rate limiting are not
covered by these checks, as stated in their findings. Storing reset tokens as
SHA-256 hashes (F-04) is also left out of the list, because it cannot be
observed through the API; it was confirmed by reading the code.

# Resumo em português

Esta avaliação de exemplo cobre a API do Ledgerly, um sistema fictício de
faturas usado por várias empresas. Foram encontradas sete falhas em login,
sessão e controle de acesso: duas críticas, três altas, uma média e uma baixa.

As mais graves permitem que qualquer pessoa na internet entre como
administrador de qualquer empresa cliente, seja forjando um token sem
assinatura (F-01), seja calculando o código de redefinição de senha a partir do
e-mail e do minuto atual (F-04). Também foi possível ler faturas de outras
empresas trocando o número na URL (F-03), mudar papéis de usuários sem
permissão (F-02), usar tokens de homologação em produção (F-06), ler relatórios
de receita pelo cache (F-05) e descobrir quais e-mails têm conta (F-07).

Todas as correções foram aplicadas e retestadas em 11 de dezembro de 2026: os
sete ataques são bloqueados no código corrigido, e o uso normal continua
funcionando. Trocar a senha pelo reset agora também encerra as sessões abertas
antes. Os testes também foram conferidos: apagar qualquer uma das 21
checagens de segurança das correções faz algum teste falhar.
