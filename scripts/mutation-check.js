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

// Copies the project to a fresh temp folder, applies an optional mutant and runs the tests.
function runTests(mutant) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ledgerly-${mutant ? mutant.id : 'control'}-`));
  try {
    copy(ROOT, dir);
    fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'), 'junction');
    if (mutant) {
      const file = path.join(dir, mutant.file);
      const src = fs.readFileSync(file, 'utf8');
      const hits = src.split(mutant.from).length - 1;
      if (hits !== 1) {
        console.error(`${mutant.id}: the code to remove was found ${hits} times in ${mutant.file}, expected once. Update the mutant.`);
        process.exit(2);
      }
      fs.writeFileSync(file, src.replace(mutant.from, mutant.to));
    }
    const r = spawnSync(process.execPath, ['--test'], { cwd: dir, encoding: 'utf8' });
    const out = `${r.stdout}\n${r.stderr}`;
    const num = (label) => Number((new RegExp(`^# ${label} (\\d+)`, 'm').exec(out) || [])[1] || 0);
    return { status: r.status, tests: num('tests'), pass: num('pass'), fail: num('fail'), out };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// Control run: the unchanged copy must pass. Otherwise a broken copy (a missing
// node_modules link, say) would make every mutant look caught.
const control = runTests(null);
if (control.status !== 0 || control.fail !== 0 || control.tests === 0) {
  console.error('Control run failed: the unchanged copy does not pass its tests, so mutant results would mean nothing.');
  console.error(control.out.split('\n').slice(-30).join('\n'));
  process.exit(2);
}
console.log(`control  unchanged copy: ${control.pass}/${control.tests} tests pass\n`);

// A mutant counts as caught only when the suite ran and at least one test failed.
let survivors = 0;
let errors = 0;
for (const m of MUTANTS) {
  const r = runTests(m);
  const caught = r.status !== 0 && r.fail > 0;
  const crashed = r.status !== 0 && r.fail === 0;
  if (crashed) errors++;
  else if (!caught) survivors++;
  const label = caught ? 'killed  ' : crashed ? 'ERROR   ' : 'SURVIVED';
  console.log(`${label} ${m.id.padEnd(4)} ${m.finding}  ${m.what}${caught ? `  (${r.fail} failing)` : ''}`);
}
const caughtCount = MUTANTS.length - survivors - errors;
console.log(`\n${caughtCount}/${MUTANTS.length} fix checks are guarded by a failing test.`);
if (errors) console.log(`${errors} mutant(s) crashed the run without a failing test; treat them as not proven.`);
process.exit(survivors || errors ? 1 : 0);
