'use strict';
// Proves that the test suite guards every fix: each mutant below removes or
// weakens one check of the fixed build, and `npm test` must fail for it.
//   npm run mutants
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

const MUTANTS = [
  // src/tokens.js, verifyStrict
  { id: 'T1', finding: 'F-01', what: 'token must have exactly three parts', file: 'src/tokens.js',
    from: "if (parts.length !== 3) throw new Error('malformed');", to: '' },
  { id: 'T2', finding: 'F-01', what: 'only the HS256 algorithm is accepted', file: 'src/tokens.js',
    from: "header.alg !== 'HS256' || ", to: '' },
  { id: 'T3', finding: 'F-01', what: 'header type must be JWT', file: 'src/tokens.js',
    from: " || header.typ !== 'JWT'", to: '' },
  { id: 'T4', finding: 'F-01', what: 'signature must match', file: 'src/tokens.js',
    from: '|| !crypto.timingSafeEqual(given, expected)', to: '' },
  { id: 'T5', finding: 'F-01', what: 'exp claim is required', file: 'src/tokens.js',
    from: "typeof payload.exp !== 'number' || ", to: '' },
  { id: 'T6', finding: 'F-01', what: 'expired tokens are refused', file: 'src/tokens.js',
    from: ' || payload.exp < now()', to: '' },
  { id: 'T7', finding: 'F-06', what: 'audience must match the environment', file: 'src/tokens.js',
    from: "if (payload.aud !== audience) throw new Error('wrong audience');", to: '' },
  // src/app.js, fixed-mode branches
  { id: 'A0', finding: 'F-04', what: 'a password reset ends older sessions', file: 'src/app.js',
    from: "if ((claims.ver || 0) !== (user.tokenVersion || 0)) return res.status(401).json({ error: 'session ended, please log in again' });", to: '' },
  { id: 'S1', finding: 'F-04', what: 'password change bumps the session version', file: 'src/store.js',
    from: 'user.tokenVersion = (user.tokenVersion || 0) + 1;', to: '' },
  { id: 'A1', finding: 'F-06', what: 'no shared default secret', file: 'src/app.js',
    from: "(FIXED ? crypto.randomBytes(32).toString('hex') : LEGACY_DEFAULT_SECRET)", to: 'LEGACY_DEFAULT_SECRET' },
  { id: 'A2', finding: 'F-01', what: 'org and role are loaded from the store', file: 'src/app.js',
    from: 'const user = store.users.get(claims.sub);', to: 'const user = { id: claims.sub, email: claims.email, orgId: claims.org, role: claims.role };' },
  { id: 'A3', finding: 'F-01', what: 'tokens for unknown users are refused', file: 'src/app.js',
    from: "if (!user) return res.status(401).json({ error: 'invalid token' });", to: '' },
  { id: 'A4', finding: 'F-07', what: 'same login message for unknown email', file: 'src/app.js',
    from: "error: FIXED ? 'invalid email or password' : 'no account with that email'", to: "error: 'no account with that email'" },
  { id: 'A5', finding: 'F-07', what: 'same reset answer for unknown email', file: 'src/app.js',
    from: "return FIXED ? res.json({ ok: true }) : res.status(404)", to: 'return res.status(404)' },
  { id: 'A6', finding: 'F-04', what: 'reset token is random', file: 'src/app.js',
    from: "token = crypto.randomBytes(32).toString('base64url');", to: 'token = legacyResetToken(user.email, currentMinute());' },
  { id: 'A7', finding: 'F-04', what: 'reset token is single use', file: 'src/app.js',
    from: 'store.resets.delete(key);', to: '' },
  { id: 'A8', finding: 'F-04', what: 'reset token expires', file: 'src/app.js',
    from: ' || entry.expires < Date.now()', to: '' },
  { id: 'A9', finding: 'F-03', what: 'invoice lookup is scoped to the tenant', file: 'src/app.js',
    from: '(FIXED && invoice.orgId !== req.user.orgId)', to: 'false' },
  { id: 'A10', finding: 'F-02', what: 'role change requires the same org', file: 'src/app.js',
    from: 'req.user.orgId !== orgId || req.user.role', to: 'req.user.role' },
  { id: 'A11', finding: 'F-02', what: 'role change requires admin', file: 'src/app.js',
    from: " || req.user.role !== 'admin')) {", to: ')) {' },
  { id: 'A12', finding: 'F-05', what: 'access is checked before the cache', file: 'src/app.js',
    from: "if (FIXED && !allowed) return res.status(403).json({ error: 'forbidden' });", to: '' },
];

const copy = (from, to) => fs.cpSync(from, to, { recursive: true, filter: (p) => !p.includes(`${path.sep}node_modules`) && !p.includes(`${path.sep}.git`) });

let survivors = 0;
for (const m of MUTANTS) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ledgerly-${m.id}-`));
  try {
    copy(ROOT, dir);
    fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'), 'junction');
    const file = path.join(dir, m.file);
    const src = fs.readFileSync(file, 'utf8');
    if (src.split(m.from).length !== 2) throw new Error(`${m.id}: pattern not found exactly once`);
    fs.writeFileSync(file, src.replace(m.from, m.to));
    const r = spawnSync(process.execPath, ['--test'], { cwd: dir, encoding: 'utf8' });
    const killed = r.status !== 0;
    if (!killed) survivors++;
    console.log(`${killed ? 'killed  ' : 'SURVIVED'} ${m.id.padEnd(4)} ${m.finding}  ${m.what}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
console.log(`\n${MUTANTS.length - survivors}/${MUTANTS.length} fix checks are guarded by a failing test.`);
process.exit(survivors ? 1 : 0);
