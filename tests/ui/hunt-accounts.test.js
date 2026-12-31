// Test accounts page: the accounts people added and hunts registered. Sites, logins,
// notes and addresses come from agents and targets, so the tests feed hostile text and
// look for what became of it; a member gets no way to a password.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
const EVIL = '"><img src=x onerror=alert(1)>';
const now = Math.floor(Date.now() / 1000);
const account = (over = {}) => ({ id: 7, host: 'app.example.com', login: 'one@example.com', role: 'attacker', program: 'acme', platform: 'h1', has_password: true, login_url: 'https://app.example.com/login', note: 'Owner of org 42', created_at: now - 7200, made_by: 'AutoAi run 2', hunt: 2, ...over });

// page opens the page over a pretend server. Its parts keep the HTML that is written into
// them, and a click needs the control to be in there. An Error among the answers is thrown.
async function page({ role = 'admin', rows = [account()], at = '/test-accounts', answers = {} } = {}) {
  const calls = [];
  const toasts = [];
  const went = [];
  const asked = [];
  const parts = {};
  const element = (more) => ({ on: {}, dataset: {}, hidden: false, innerHTML: '', value: '', contains: () => false, querySelector: () => null, addEventListener(type, fn) { this.on[type] = fn; }, ...more });
  const byId = (id) => (parts[id] ||= element());
  const location = {};
  const goTo = (url) => { [location.pathname, location.search] = [url.split('?')[0], url.includes('?') ? `?${url.split('?')[1]}` : '']; };
  goTo(at);
  let dialog = null;
  const newDialog = () => {
    const inside = { form: element({ elements: { host: { focus() {} }, file: element() }, querySelector: (sel) => inside[sel] }), '.ta-read': element(), '.ta-site': element({ hidden: true }), '.ff-err': element({ hidden: true }), '[type="submit"]': element() };
    dialog = element({ setAttribute() {}, querySelector: (sel) => inside[sel], showModal() { this.open = true; }, close() { if (this.open) { this.open = false; this.on.close(); } }, remove() { dialog = null; } });
    return dialog;
  };
  const document = {
    addEventListener() {},
    getElementById: byId, activeElement: null, body: { appendChild() {} }, createElement: newDialog,
    querySelector: (sel) => (sel === '.ta-dialog' ? dialog : null),
  };
  const api = (method) => async (url, body) => {
    calls.push(body ? [`${method} ${url}`, JSON.parse(JSON.stringify(body))] : `${method} ${url}`);
    const a = answers[`${method} ${url.split('?')[0]}`];
    if (a instanceof Error) throw a;
    if (a) return a;
    const q = new URLSearchParams(url.split('?')[1]);
    const from = Number(q.get('offset')) || 0;
    return url.startsWith('/api/test-accounts?') ? { rows: rows.slice(from, from + Number(q.get('limit'))), total: rows.length } : {};
  };
  const window = {
    state: { _me: { role } }, isAdminUser: () => role === 'admin', addEventListener() {}, removeEventListener() {},
    apiFetch: api('GET'), apiPost: api('POST'), apiDelete: api('DELETE'), showToast: (...a) => toasts.push(a.join(' | ')),
    copyToClipboard: async (text) => { went.push(`copy ${text}`); }, navigateTo: (view, o) => went.push(`${view} ${JSON.stringify(o)} at ${location.pathname}${location.search}`),
    HuntEnginePage: { open: (p) => went.push(`hunt ${p}`) },
  };
  class FormData { constructor(form) { this.form = form; } get(name) { return this.form.values[name]; } }
  const ctx = vm.createContext({ window, document, location, history: { pushState: (_, __, url) => goTo(url) }, URLSearchParams, FormData, console, setTimeout });
  for (const f of ['html-escape.js', 'ui-helpers.js', 'hunt-accounts.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  Object.assign(window, { esc: window.HtmlEscapePage.esc, uiIcon: () => '', timeAgo: () => '2h ago', uiConfirm: async (text) => { asked.push(text); return p.confirm; } });
  const html = () => parts['ta-list'].innerHTML;
  const click = async (target, more) => {
    const e = { target, preventDefault() { this.stopped = true; }, ...more };
    await parts['view-test-accounts'].on.click(e);
    await new Promise((r) => setTimeout(r, 2));
    return e;
  };
  const p = {
    window, calls, toasts, went, asked, html, answers, confirm: true,
    part: byId,
    dialog: () => dialog,
    text: () => html().replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim(),
    act: (name, more) => {
      assert.ok(`${html()}${dialog ? '' : read('index.html')}`.includes(`data-ta="${name}"`), `no control ${name}`);
      return click({ closest: (sel) => (sel === '[data-ta]' ? { dataset: { ta: name, ...more } } : null) });
    },
    row: (id) => {
      assert.ok(html().includes(`<tr class="eg-tr" data-ta-row="${id}"`) || html().includes(`<tr class="eg-tr open" data-ta-row="${id}"`), `no row ${id}`);
      return click({ closest: (sel) => (sel === '[data-ta-row]' ? { dataset: { taRow: String(id) } } : null) });
    },
    link: (href, more) => {
      const [tag] = html().match(new RegExp(`<a href="${href.replace(/[?/.]/g, '\\$&')}"[^>]*>`)) || assert.fail(`no link ${href}`);
      return click({ closest: (sel) => (sel === 'a' ? { dataset: { taHunt: tag.includes('data-ta-hunt') ? '' : undefined }, getAttribute: () => href } : null) }, more);
    },
    search: (text) => parts['ta-search'].on.input({ target: { value: text } }),
    submit: async (values) => {
      const form = dialog.querySelector('form');
      form.values = values;
      await form.on.submit({ preventDefault() {} });
    },
  };
  await window.loadTestAccountsPage();
  return p;
}

test('a member has the page as the admin has it', async () => {
  for (const role of ['admin', 'member']) {
    const p = await page({ role, rows: [account(), account({ id: 8, login: 'two@example.com', role: 'victim', note: undefined, login_url: undefined, made_by: 'lead', hunt: undefined })] });
    assert.equal(p.text(), 'Site Login Role Program Made by Added app.example.com one@example.com Attacker h1 acme AutoAi run 2 2h ago app.example.com two@example.com Victim h1 acme lead 2h ago');
    await p.row(7);
    assert.match(p.text(), /Sign in at https:\/\/app\.example\.com\/login Note Owner of org 42 Password /);
    assert.match(p.html(), /data-ta="delete"/);
    await p.row(8);
    assert.match(p.text(), /Sign in at Not saved Note None Password /);
    await p.row(8);
    assert.doesNotMatch(p.html(), /Sign in at/, 'a second click closes it');
  }
});

test('what agents and targets wrote stays text', async () => {
  for (const role of ['admin', 'member']) {
    const p = await page({ role, rows: [account({ id: `7${EVIL}`, host: `a${EVIL}`, login: `b${EVIL}`, role: `c${EVIL}`, program: `d${EVIL}`, platform: `e${EVIL}`, made_by: `f${EVIL}`, hunt: `2${EVIL}`, note: `g${EVIL}`, login_url: `javascript:alert(1)//${EVIL}` })] });
    assert.ok(p.html().includes('data-ta-row="0"') && p.text().includes('Other'), 'an id is a number, an unknown role is Other');
    p.window.TestAccountsPage.clearSessionState();
    const q = await page({ role, rows: [account({ host: `a${EVIL}`, login: `b${EVIL}`, note: `g${EVIL}`, login_url: `javascript:alert(1)//${EVIL}`, made_by: `f${EVIL}` })] });
    await q.row(7);
    for (const html of [p.html(), q.html()]) assert.doesNotMatch(html, /<img|href="javascript|="[^"]*"[^\s>]/);
    assert.ok(q.text().includes('javascript:alert(1)//&quot;&gt;&lt;img'), 'an address that is no web address is shown, not linked');
  }
  const failed = await page({ answers: { 'GET /api/test-accounts': new Error(`no ${EVIL}`) } });
  assert.match(failed.text(), /could not be loaded: no &quot;&gt;&lt;img src=x onerror=alert\(1\)&gt;\. Try again$/);
  await failed.act('retry');
  assert.equal(failed.calls.length, 2);
});

test('the hunt that made an account opens in the dashboard, one that is gone does not', async () => {
  const p = await page({ rows: [account(), account({ id: 8, made_by: 'AutoAi run 1', hunt: undefined })] });
  assert.equal((await p.link('/hunts/function/tasks/detail/?id=2')).stopped, true);
  assert.deepEqual(p.went, ['hunt /function/tasks/detail/?id=2']);
  assert.equal((await p.link('/hunts/function/tasks/detail/?id=2', { metaKey: true })).stopped, undefined, 'a new tab is the browser\'s');
  assert.equal(p.html().split('data-ta-hunt').length, 2);
  await p.row(8);
  assert.equal((await p.link('https://app.example.com/login')).stopped, undefined);
  assert.equal(p.went.length, 1);
});

test('the admin shows and copies a password, and it goes when the row closes', async () => {
  const p = await page({ rows: [account(), account({ id: 8, has_password: false })], answers: { 'GET /api/test-accounts/7/reveal': { secret: `fixture ${EVIL}` } } });
  await p.row(7);
  await p.act('copy');
  assert.deepEqual([p.went.pop(), p.toasts.pop()], [`copy fixture ${EVIL}`, 'success | Password copied']);
  assert.ok(!p.html().includes('fixture'), 'copied without showing it');
  await p.act('show');
  assert.ok(p.html().includes('<code>fixture &quot;&gt;&lt;img src=x onerror=alert(1)&gt;</code>'));
  await p.act('copy');
  assert.equal(p.calls.filter((c) => c === 'GET /api/test-accounts/7/reveal').length, 2, 'the shown one is not read again');
  await p.act('hide');
  assert.ok(!p.html().includes('fixture'));
  await p.act('show');
  await p.row(8);
  assert.ok(!p.html().includes('fixture') && p.text().includes('Password None saved Delete'));
  await p.row(7);
  assert.ok(!p.html().includes('fixture'), 'closed and opened again');
  await p.act('show');
  await p.window.loadTestAccountsPage();
  assert.ok(!p.html().includes('fixture') && p.html().includes('data-ta="show"'), 'the page was opened again');

  const locked = await page({ answers: { 'GET /api/test-accounts/7/reveal': new Error('the password does not open') } });
  await locked.row(7);
  await locked.act('show');
  await locked.act('copy');
  assert.deepEqual(locked.toasts, ['error | Password not shown | the password does not open', 'error | Password not copied | the password does not open']);
});

test('a password that a hunt replaced is shown beside the new one, and goes with it', async () => {
  const p = await page({ answers: { 'GET /api/test-accounts/7/reveal': { secret: 'fixture-now', former_secrets: ['fixture-2', `fixture-1 ${EVIL}`] } } });
  await p.row(7);
  assert.doesNotMatch(p.text(), /Before/);
  await p.act('show');
  assert.match(p.text(), /Password fixture-now Copy Hide Before fixture-2 fixture-1 &quot;&gt;&lt;img src=x onerror=alert\(1\)&gt; Replaced by an AutoAi run Delete$/);
  await p.act('copy');
  assert.deepEqual(p.went, ['copy fixture-now']);
  await p.act('hide');
  assert.doesNotMatch(p.html(), /Before|fixture/);
  await p.act('show');
  p.window.TestAccountsPage.clearSessionState();
  await p.window.loadTestAccountsPage();
  await p.row(7);
  assert.doesNotMatch(p.html(), /Before|fixture/);

  const once = await page({ answers: { 'GET /api/test-accounts/7/reveal': { secret: 'fixture-now', former_secrets: null } } });
  await once.row(7);
  await once.act('show');
  assert.match(once.text(), /Password fixture-now Copy Hide Delete$/);
});

test('a password that arrives late does not land in another row', async () => {
  let arrive;
  const p = await page({ rows: [account(), account({ id: 8 })] });
  p.window.apiFetch = () => new Promise((r) => { arrive = r; });
  await p.row(7);
  await p.act('show');
  await p.row(8);
  arrive({ secret: 'fixture' });
  await new Promise((r) => setTimeout(r, 2));
  assert.ok(!p.html().includes('fixture'));
});

test('a saved sign-in shows how it is, and can be removed', async () => {
  const sign = (over) => ({ site: 'app.example.com', state: 'ok', saved_by: '', saved_at: now - 7200, checked_at: now - 60, ...over });
  const rows = [account({ sign_ins: [sign(), sign({ site: `sso.example.com${EVIL}`, state: 'expired' })] }), account({ id: 8, login: 'two@example.com', sign_ins: [sign({ state: 'expired' })] }), account({ id: 9, login: 'three@example.com' })];
  const p = await page({ rows });
  const label = (login) => (p.html().match(new RegExp(`<td title="${login}">(?:<span class="[^"]*" role="img" aria-label="([^"]*)"[^>]*></span>)?${login}</td>`)) || assert.fail(login))[1];
  assert.deepEqual(['one', 'two', 'three'].map((n) => label(`${n}@example.com`)), ['Sign-in saved', 'Saved sign-in expired', undefined]);
  await p.row(7);
  assert.match(p.text(), /Sign-in app\.example\.com Works checked 2h ago, saved 2h ago Remove sso\.example\.com/);
  assert.ok(!p.html().includes('<img'));
  p.confirm = false;
  await p.act('forget', { site: 'app.example.com' });
  assert.ok(!p.calls.some((c) => String(c).startsWith('DELETE')));
  p.confirm = true;
  await p.act('forget', { site: 'app.example.com' });
  assert.match(p.asked[1], /The account stays\./);
  assert.ok(p.calls.includes('DELETE /api/test-accounts/7/sign-ins/app.example.com'));
});

test('delete asks first, and says what stays', async () => {
  const p = await page();
  await p.row(7);
  p.confirm = false;
  await p.act('delete');
  assert.deepEqual(p.asked, ['Delete one@example.com on app.example.com from this list?\nThe account on the site stays as it is.']);
  assert.ok(!p.calls.some((c) => c.startsWith('DELETE')));
  p.confirm = true;
  await p.act('delete');
  assert.deepEqual(p.calls.slice(-2), ['DELETE /api/test-accounts/7', 'GET /api/test-accounts?limit=1000&offset=0']);
});

test('add sends what the form holds, and for the program the page shows', async () => {
  const p = await page({ at: '/test-accounts?platform=h1&program=acme', answers: { 'POST /api/test-accounts': { created: true } } });
  assert.match(read('index.html'), /<button[^>]*data-ta="add">/, 'nothing hides the button');
  assert.equal(p.part('ta-program').innerHTML, '<span>acme</span>', 'the list does not go by the platform');
  await p.act('add');
  const form = p.dialog().innerHTML;
  assert.deepEqual(Array.from(form.matchAll(/ name="(\w+)"/g), (m) => m[1]), ['host', 'role', 'login', 'secret', 'login_url', 'note']);
  assert.match(form, /name="secret"[^>]* type="password" autocomplete="new-password"/, 'the browser must not fill in the password of the dashboard');
  await p.submit({ host: ' app.example.com ', role: '', login: 'new@example.com', secret: 'fixture', login_url: '', note: 'Org 43' });
  assert.deepEqual(p.calls.at(-2), ['POST /api/test-accounts', { host: 'app.example.com', login: 'new@example.com', secret: 'fixture', role: '', login_url: '', note: 'Org 43', program: 'acme', platform: 'h1' }]);
  assert.equal(p.calls.at(-1), 'GET /api/test-accounts?limit=1000&offset=0&program=acme');
  assert.deepEqual([p.dialog(), p.toasts], [null, ['success | Account saved']]);

  await p.act('all');
  assert.equal(p.part('ta-program').hidden, true);
  assert.equal(p.calls.at(-1), 'GET /api/test-accounts?limit=1000&offset=0');

  const known = await page({ answers: { 'POST /api/test-accounts': { created: false } } });
  await known.act('add');
  await known.submit({ host: 'app.example.com', login: 'one@example.com' });
  assert.deepEqual(known.toasts, ['success | Account updated | This login was already saved for the site.']);

  const refused = await page({ answers: { 'POST /api/test-accounts': new Error('host is required') } });
  await refused.act('add');
  await refused.submit({ host: '/' });
  const error = refused.dialog().querySelector('.ff-err');
  assert.deepEqual([error.hidden, error.textContent, refused.dialog().querySelector('[type="submit"]').disabled], [false, 'host is required', false]);
});

test('a file is shown first and saved then', async () => {
  const SAVED = { added: 2, updated: 1, ids: [1, 2, 3], skipped: [{ line: 4, why: 'no password' }] };
  const p = await page({ at: '/test-accounts?platform=h1&program=acme' });
  const sent = () => p.calls.filter((c) => Array.isArray(c)).map(([, body]) => body);
  await p.act('import');
  const box = p.dialog();
  const [read, site, ok, error] = ['.ta-read', '.ta-site', '[type="submit"]', '.ff-err'].map((sel) => box.querySelector(sel));
  const choose = (...files) => box.querySelector('form').elements.file.on.change({ target: { files } });
  const file = (text, over) => ({ name: 'accounts.csv', size: text.length, text: async () => text, ...over });
  assert.equal(ok.disabled, true, 'there is nothing to import yet');

  await choose(file('x', { size: 2 << 20 }));
  assert.deepEqual([error.hidden, error.textContent, sent().length], [false, 'The file is larger than 1 MB.', 0]);

  p.answers['POST /api/test-accounts/import'] = { rows: [], skipped: [{ line: 1, why: `no login ${EVIL}` }], added: 0, updated: 0 };
  await choose(file('nothing'));
  assert.match(read.innerHTML, /No account found.*Line 1: no login &quot;&gt;&lt;img/s);
  assert.deepEqual([error.hidden, ok.disabled, site.hidden], [true, true, true]);

  p.answers['POST /api/test-accounts/import'] = { rows: [{ line: 2, host: 'app.example.com', login: `one${EVIL}`, role: 'victim', known: true }, { line: 3, host: '', login: 'two', note: EVIL }], left_out: [`seed${EVIL}`], needs_site: 1, added: 0, updated: 0 };
  await choose(file('the text'));
  assert.doesNotMatch(read.innerHTML, /<img/);
  assert.match(read.innerHTML, /app\.example\.com.*saved already.*Victim.*None.*two.*Not imported from the columns: seed/s);
  assert.deepEqual([ok.disabled, ok.textContent, site.hidden], [false, 'Import 2 accounts', false]);

  p.answers['POST /api/test-accounts/import'] = new Error('This is not a site.');
  await p.submit({ site: '/' });
  assert.deepEqual([error.textContent, p.dialog() === box, ok.disabled], ['This is not a site.', true, false]);
  p.answers['POST /api/test-accounts/import'] = SAVED;
  await p.submit({ site: ' app.example.com ' });
  const whole = { text: 'the text', file: 'accounts.csv', program: 'acme', platform: 'h1' };
  assert.deepEqual(sent().slice(-3), [{ ...whole, check: true }, { ...whole, site: '/' }, { ...whole, site: 'app.example.com' }]);
  assert.deepEqual([p.dialog(), p.toasts], [null, ['success | 3 accounts imported | 1 already saved, now with the password of the file. 1 line left out']]);
  assert.equal(p.calls.at(-1), 'GET /api/test-accounts?limit=1000&offset=0&program=acme');
});

test('search looks at everything a row says', async () => {
  const p = await page({ rows: [account(), account({ id: 8, host: 'shop.example.com', login: 'two@example.com', role: 'victim', program: 'globex', platform: 'bc', made_by: 'lead', hunt: undefined, note: 'Org 43' })] });
  const found = () => Array.from(p.html().matchAll(/data-ta-row="(\d+)"/g), (m) => Number(m[1]));
  for (const [text, want] of [['', [7, 8]], ['SHOP', [8]], ['two@', [8]], ['attacker', [7]], ['globex', [8]], ['AutoAi run 2', [7]], ['org 43', [8]], ['shop attacker', []]]) {
    p.search(text);
    assert.deepEqual(found(), want, text);
  }
  assert.equal(p.text(), 'No account matches.');
  assert.equal(p.calls.length, 1, 'without asking the server');
});

test('a list longer than one answer is read to its end', async () => {
  const p = await page({ rows: Array.from({ length: 2300 }, (_, i) => account({ id: i + 1 })) });
  assert.deepEqual(p.calls, [0, 1000, 2000].map((n) => `GET /api/test-accounts?limit=1000&offset=${n}`));
  assert.equal(p.html().split('data-ta-row=').length - 1, 2300);
});

test('an empty page says where accounts come from', async () => {
  assert.equal((await page({ rows: [] })).text(), 'No test accounts yet. The accounts that AutoAi runs make appear here, and you can add your own.');
  assert.equal((await page({ rows: [], at: '/test-accounts?program=acme' })).text(), 'No test account is saved for this program.');
});

test('the next user of the tab finds nothing of the last one', async () => {
  const p = await page({ answers: { 'GET /api/test-accounts/7/reveal': { secret: 'fixture' } } });
  await p.row(7);
  await p.act('show');
  await p.act('add');
  p.window.TestAccountsPage.clearSessionState();
  assert.deepEqual([p.html(), p.dialog()], ['', null]);
  p.search('');
  assert.equal(p.html(), '');

  let arrive;
  p.window.apiFetch = () => new Promise((r) => { arrive = r; });
  const loading = p.window.loadTestAccountsPage();
  p.window.TestAccountsPage.clearSessionState();
  arrive({ rows: [account()], total: 1 });
  await loading;
  assert.equal(p.html(), '', 'a list that was on its way');
});

test('the page is in the menu, for members too, and other pages lead to it', async () => {
  const entry = read('index.html').match(/<div[^>]*id="nav-test-accounts"[^>]*>/)[0];
  assert.match(entry, /class="nav-item"[^>]*data-label="Test accounts"/);
  assert.doesNotMatch(entry, /data-hunt/, 'it is there without an engine and without being admin');
  const window = { addEventListener() {} };
  const ctx = vm.createContext({ window, console, location: { pathname: '/' } });
  for (const f of ['app-config-state.js', 'router-core.js']) vm.runInContext(read(`pages/${f}`), ctx);
  assert.ok(window.AppConfigState.VIEWS.includes('test-accounts'));
  assert.deepEqual([window.pathForView('test-accounts'), window.viewForPath('/test-accounts')], ['/test-accounts', 'test-accounts']);

  const p = await page();
  p.window.TestAccountsPage.open('h1', 'acme & co');
  assert.deepEqual(p.went, ['test-accounts {"noHistory":true} at /test-accounts?platform=h1&program=acme+%26+co']);
  assert.match(read('pages/programs.js'), /if \(act === 'test-accounts'\) \{ close\(\); window\.TestAccountsPage\.open\(p\.platform, p\.handle\); return; \}/);
  assert.match(read('pages/tasks.js'), /case 'accounts': window\.TestAccountsPage\.open\(r\.platform, r\.program\); break;/);
});
