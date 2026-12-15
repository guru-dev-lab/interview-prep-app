// 16 Dec owner: "adding session directly from the electron … won't load title, logo or anything … and when generating
// answer it's failing" + "there is no way to delete it too".
// Cause (live log): the AI account ran out of credit, every call was refused, and /build HID it: it saved "New Session",
// no role, stock questions, answered 200, and the launcher opened the broken session as if it worked.
//
// Usage (LOCAL server + LOCAL database only):
//   AI down:  run the server with a dead ANTHROPIC_API_KEY, then  node test/new-session-ai-down-e2e.js http://localhost:3999 down
//   AI up:    run the server with the real key,              then  node test/new-session-ai-down-e2e.js http://localhost:3999 up
//   ("up" spends one small Haiku build, about 2 cents)
const X = require('path').join(__dirname, '..');
require(X + '/node_modules/dotenv').config({ path: X + '/.env' });
const { chromium } = require('/Users/rba-home/.local/node/lib/node_modules/@playwright/mcp/node_modules/playwright');
const { Pool } = require(X + '/node_modules/pg'); const jwt = require(X + '/node_modules/jsonwebtoken');
const B = process.argv[2] || 'http://localhost:3999', MODE = process.argv[3] || 'down';
if (!/127\.0\.0\.1|localhost/.test(process.env.DATABASE_URL || '') || !/localhost|127\.0\.0\.1/.test(B)) { console.error('Refusing: not local'); process.exit(2); }
let pass = 0, fail = 0; const check = (ok, l, d) => { ok ? pass++ : fail++; console.log((ok ? 'PASS ' : 'FAIL ') + l + (!ok && d ? '\n     ' + d : '')); };
const BRIDGE = `(() => { window.__calls = []; const fixed = { isElectron: true, isWindows: false, getServerUrl: () => Promise.resolve(location.origin) };
  window.electronAPI = new Proxy({}, { get: (_, k) => k in fixed ? fixed[k] : (...a) => { window.__calls.push([String(k), a]); return Promise.resolve(null); } }); })();`;
const RESUME = 'Jane Doe. Data Analyst at Acme Corp 2020-Present: SQL, Tableau and Python dashboards for finance. Analyst at Beta LLC 2017-2020.';
const JD = 'Globex Corporation is hiring a Senior Data Analyst. You will build SQL models in Snowflake, Tableau dashboards and Python automations for the finance team. 5+ years SQL required.';

(async () => {
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  const email = 'new-session-e2e@local.test';
  let u = (await pool.query('SELECT * FROM users WHERE email=$1', [email])).rows[0];
  if (!u) u = (await pool.query("INSERT INTO users (email, name, plan) VALUES ($1,'NS Tester','premium') RETURNING *", [email])).rows[0];
  const token = jwt.sign({ userId: u.id, name: u.name, email, isAdmin: false, plan: 'premium', suspended: false }, process.env.JWT_SECRET, { expiresIn: '1h' });
  const H = { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token };
  const api = async (m, p, body) => { const r = await fetch(B + p, { method: m, headers: H, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json().catch(() => ({})) }; };
  const count = async () => (await pool.query('SELECT count(*)::int n FROM sessions WHERE user_id=$1', [u.id])).rows[0].n;
  // a previous session so the launcher offers its résumé
  if (!(await count())) await pool.query("INSERT INTO sessions (user_id, company, role, resume, jd) VALUES ($1,'Acme Corp','Data Analyst',$2,'old jd')", [u.id, RESUME]);

  // ---- API: the build route itself ----
  const c = await api('POST', '/api/sessions', { resume: RESUME, jd: JD, company: '', role: '' });
  const b = await api('POST', '/api/sessions/' + c.body.id + '/build');
  const row = (await pool.query('SELECT company, role FROM sessions WHERE id=$1', [c.body.id])).rows[0];
  const nq = (await pool.query('SELECT count(*)::int n FROM questions WHERE session_id=$1', [c.body.id])).rows[0].n;
  if (MODE === 'down') {
    check(b.status === 503, 'AI down: build answers 503, not a fake 200', 'status ' + b.status);
    check(/AI/.test(b.body.error || '') && !/credit|billing|api key/i.test(b.body.error || ''), 'AI down: plain error for the user (no billing/key talk)', b.body.error);
    check(row.company !== 'New Session' && nq === 0, 'AI down: nothing half-built saved (no "New Session", no stock questions)', JSON.stringify({ row, nq }));
  } else {
    check(b.status === 200 && /globex/i.test(row.company) && /analyst/i.test(row.role) && nq > 10, 'AI up: build fills company, role, questions', JSON.stringify({ status: b.status, row, nq }));
  }
  const d = await api('DELETE', '/api/sessions/' + c.body.id);
  check(d.status === 200 && d.body.ok, 'API: delete route works for this plan', JSON.stringify(d));

  // ---- UI: the desktop launcher ----
  const br = await chromium.launch({ channel: 'chrome' });
  const ctx = await br.newContext({ viewport: { width: 420, height: 720 } }); await ctx.addInitScript(BRIDGE);
  const L = await ctx.newPage(); const errs = []; L.on('pageerror', e => errs.push(e.message));
  await L.goto(B + '/launcher?authed=1&token=' + encodeURIComponent(token)); await L.waitForSelector('.ns-new', { timeout: 8000 });
  const before = await count();
  await L.click('.ns-new'); await L.waitForTimeout(600);
  await L.fill('#ns-jd', JD); await L.click('#ns-build');
  await L.waitForFunction(() => !document.getElementById('ns-build').disabled, null, { timeout: 120000 });
  await L.waitForTimeout(300);
  const loads = await L.evaluate(() => window.__calls.filter(c => c[0] === 'loadCanvas').length);
  const errTxt = await L.evaluate(() => { const e = document.getElementById('ns-error'); return e && e.style.display !== 'none' ? e.textContent : ''; });
  if (MODE === 'down') {
    check(loads === 0, 'launcher, AI down: does NOT open a broken session', 'loadCanvas calls ' + loads);
    check(/AI/.test(errTxt), 'launcher, AI down: says why on screen', JSON.stringify(errTxt));
    check(await count() === before + 1, 'launcher, AI down: one session saved for the retry', (await count()) + ' vs ' + before);
    // press again: the SAME session is retried, no second one is made (each create counts against the plan)
    await L.click('#ns-build');
    await L.waitForFunction(() => !document.getElementById('ns-build').disabled, null, { timeout: 120000 });
    check(await count() === before + 1, 'launcher, retry: reuses the same session (no extra one used up)', (await count()) + ' vs ' + before);
  } else {
    check(loads === 1 && !errTxt, 'launcher, AI up: opens the built session', JSON.stringify({ loads, errTxt }));
  }

  // ---- UI: the website's Build My Prep (same route, same rule) ----
  const W = await ctx.newPage(); W.on('pageerror', e => errs.push('web: ' + e.message));
  await W.addInitScript(t => localStorage.setItem('token', t), token);
  await W.goto(B + '/'); await W.waitForTimeout(1500);
  const wBefore = await count();
  const runBuild = () => W.evaluate(async ([r, j]) => { document.getElementById('t-res').value = r; document.getElementById('t-jd').value = j; await buildSession(); await new Promise(r => setTimeout(r, 1200)); // success opens the session 400 ms later
    return { prep: document.getElementById('v-prep').classList.contains('active'), toast: document.getElementById('toast').textContent, err: document.getElementById('toast').className.includes('err') }; }, [RESUME, JD + ' (web)']);
  let w = await runBuild();
  if (MODE === 'down') {
    check(!w.prep && w.err && /AI/.test(w.toast), 'website, AI down: says why, does not open a broken session', JSON.stringify(w));
    w = await runBuild();
    check(await count() === wBefore + 1, 'website, retry: reuses the same session', (await count()) + ' vs ' + wBefore);
  } else {
    check(w.prep && !w.err, 'website, AI up: opens the built session', JSON.stringify(w));
  }
  await W.close();

  // ---- UI: delete a session from the launcher list ----
  await L.goto(B + '/launcher?authed=1&token=' + encodeURIComponent(token)); await L.waitForSelector('.session-item', { timeout: 8000 });
  const n0 = await count(), items0 = await L.locator('.session-item').count();
  check(await L.locator('.session-item .s-x').count() === items0, 'every session row has a remove ×');
  await L.locator('.session-item .s-x').first().click(); await L.waitForTimeout(200);
  check(await L.isVisible('.session-item .as-yes') && (await count()) === n0, '× asks first (nothing deleted yet)');
  await L.click('.session-item .as-no'); await L.waitForTimeout(400);
  check((await count()) === n0 && (await L.locator('.session-item').count()) === items0, 'Keep: nothing deleted, list back');
  await L.locator('.session-item .s-x').first().click(); await L.waitForTimeout(200);
  await L.click('.session-item .as-yes'); await L.waitForTimeout(1500);
  check((await count()) === n0 - 1 && (await L.locator('.session-item').count()) === items0 - 1, 'Remove: deleted on the server and gone from the list', JSON.stringify({ db: await count(), n0 }));
  check((await L.evaluate(() => window.__calls.filter(c => c[0] === 'loadCanvas').length)) === 0, '× never opens the session'); // page was reloaded: counter starts at 0
  await L.screenshot({ path: (process.env.OUT || '/tmp') + '/launcher-after-delete-' + MODE + '.png' });
  check(errs.length === 0, 'no page errors', errs.join(' | '));

  await br.close(); await pool.end();
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
