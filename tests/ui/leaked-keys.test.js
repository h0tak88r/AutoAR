// Leaked keys page: values come one at a time and leave with the page, what
// agents and targets wrote is only ever text, and members never see the page.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
const src = read('pages/leaked-keys.js');

// Just enough DOM for a page that builds its own nodes. There is no innerHTML:
// setting it throws.
class Node {
  constructor(tag, text) { this.tag = tag; this.text = text; this.children = []; this.attrs = {}; this.on = {}; this.parentNode = null; }
  set innerHTML(v) { throw new Error('innerHTML used: ' + v); }
  get textContent() { return this.tag === '#text' ? this.text : this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.children = [new Node('#text', String(v))]; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(ev, fn) { this.on[ev] = fn; }
  appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
  replaceChildren(...c) { this.children.forEach((x) => { x.parentNode = null; }); this.children = []; c.forEach((x) => this.appendChild(x)); }
  all(fn, out = []) { this.children.forEach((c) => { if (fn(c)) out.push(c); c.all(fn, out); }); return out; }
  find(fn) { return this.all(fn)[0]; }
  focus() { Node.document.activeElement = this; }
  scrollIntoView() {}
}

const settle = () => new Promise((r) => setTimeout(r, 5));
const ORDER = ['valid', 'unverified', 'reported', 'revoked', 'invalid'];
const VALUE = (id) => `value-of-${id}`;
const key = (over) => ({ id: 1, kind: 'api_key', name: 'Stripe key in main.js', host: 'shop.example.com', program: 'acme', platform: 'h1',
  location: 'https://shop.example.com/main.js', status: 'valid', access: 'Reads all orders', preview: 'sk_l…(32 chars)', has_login: false,
  first_seen: 1766361600, source: 'autoar-hunt', agent: 'AutoAR Hunt', session: 'hunt 7', ...over });

async function page({ keys = [], search = '', hang = false } = {}) {
  const view = new Node('div');
  const head = new Node('head');
  const document = {
    head,
    getElementById: (id) => (id === 'view-leaked-keys' ? view : head.children.find((c) => c.id === id) || null),
    createElement: (tag) => new Node(tag),
    createTextNode: (t) => new Node('#text', t),
  };
  Node.document = document;
  const location = { pathname: '/leaked-keys', search };
  const calls = [];
  const toasts = [];
  const went = [];
  const copied = [];
  const server = { keys, fail: '', confirm: true, copyFails: false, hold: null };
  const list = (u) => {
    const q = new URL(u, 'https://autoar.example').searchParams;
    const has = (k) => ['name', 'host', 'note'].some((f) => String(k[f] || '').toLowerCase().includes((q.get('q') || '').toLowerCase()));
    const but = server.keys.filter((k) => has(k) && (!q.get('program') || k.program === q.get('program')) && (!q.get('id') || k.id === Number(q.get('id'))));
    const statuses = {};
    but.forEach((k) => { statuses[k.status] = (statuses[k.status] || 0) + 1; });
    const rows = but.filter((k) => !q.get('status') || k.status === q.get('status')).sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
    const at = Number(q.get('offset'));
    return { rows: rows.slice(at, at + Number(q.get('limit'))), total: rows.length, statuses, programs: ['acme', 'beta'] };
  };
  const api = (method) => async (u, body) => {
    calls.push([method, u, ...(body ? [JSON.stringify(body)] : [])]);
    if (server.hold && server.hold.test(u)) await new Promise((r) => { server.release = r; });
    if (server.fail) throw new Error(server.fail);
    if (hang) return new Promise(() => {});
    const id = Number((/found-secrets\/(\d+)/.exec(u) || [])[1]);
    if (!id) return list(u);
    const k = server.keys.find((x) => x.id === id);
    if (method === 'GET') return { id, login: k.has_login ? 'deploy-bot' : '', secret: VALUE(id) };
    if (method === 'DELETE') { server.keys = server.keys.filter((x) => x.id !== id); return { deleted: id }; }
    return { row: Object.assign(k, body) };
  };
  const listeners = {};
  const window = {
    state: { view: 'leaked-keys' }, timeAgo: () => '2h ago',
    addEventListener: (ev, fn) => { listeners[ev] = fn; },
    showToast: (...a) => toasts.push(a),
    apiFetch: api('GET'), apiPatch: api('PATCH'), apiDelete: api('DELETE'),
    uiConfirm: async (text) => { went.push(['confirm', text]); return server.confirm; },
    copyToClipboard: async (v) => { if (server.copyFails) throw new Error('not allowed'); copied.push(v); },
    HuntEnginePage: { open: (p) => went.push(['hunt', p]) },
    navigateTo: (v) => went.push(['view', v]),
    FindingsPage: { openDetail: (id) => went.push(['finding', id]) },
  };
  const history = { replaceState: (s, t, u) => { location.search = ''; went.push(['url', u]); } };
  vm.runInNewContext(src, { window, document, location, history, console, URLSearchParams, setTimeout: (fn) => setTimeout(fn, 0), clearTimeout, Date });
  const loaded = window.loadLeakedKeysPage();
  if (!hang) await loaded;
  const p = {
    view, calls, toasts, went, copied, server, window, document, listeners,
    text: () => view.textContent,
    rows: () => view.all((n) => n.tag === 'tr' && n.parentNode.tag === 'tbody' && !n.className.includes('lk-extra')),
    byLabel: (label) => view.find((n) => ['button', 'input', 'select', 'textarea'].includes(n.tag) && (n.attrs['aria-label'] === label || n.textContent === label)),
    statusOf: (name) => view.find((n) => n.tag === 'label' && n.textContent.startsWith(`Status of ${name}`)).find((n) => n.tag === 'select'),
    last: (method = 'GET') => calls.filter((c) => c[0] === method).at(-1),
    query: () => new URL(calls.filter((c) => /secrets\?/.test(c[1])).at(-1)[1], 'https://autoar.example').searchParams,
    press: async (label) => { const b = p.byLabel(label); assert.ok(b, `no button "${label}"`); b.focus(); b.on.click({ preventDefault() {} }); await settle(); },
  };
  return p;
}

test('a row says what the key is, where it was, what it opens and who recorded it', async () => {
  const p = await page({ keys: [key({ finding_id: 42, note: 'Ask before use', has_login: true }),
    key({ id: 2, name: 'Mail password', kind: 'password', status: 'unverified', access: '', program: '', source: 'mcp', agent: '', session: '', location: '' })] });
  const [a, b] = p.rows().map((r) => r.textContent);
  for (const want of ['Stripe key in main.js', 'API key sk_l…(32 chars), with a login', 'shop.example.com', 'https://shop.example.com/main.js', 'acme on HackerOne',
    'Reads all orders', 'Note: Ask before use', '2h ago', 'Hunt 7', 'Finding 42']) assert.ok(a.includes(want), `${want} in ${a}`);
  for (const want of ['Password', 'No program', 'An MCP client']) assert.ok(b.includes(want), `${want} in ${b}`);
  assert.equal(p.statusOf('Mail password').parentNode.attrs['data-s'], 'on_hold');
  const chosen = (name) => p.statusOf(name).children.filter((o) => o.selected).map((o) => o.textContent);
  assert.deepEqual([chosen('Stripe key in main.js'), chosen('Mail password')], [['Opens something'], ['Nobody tried']]);
  assert.ok(p.text().includes('2 keys, 1 opens something'));

  await p.press('Hunt 7');
  p.view.find((n) => n.tag === 'a' && n.textContent === 'Finding 42').on.click({ preventDefault() {} });
  await settle();
  assert.deepEqual(p.went, [['hunt', '/function/tasks/detail/?id=7'], ['view', 'findings'], ['finding', '42']]);
});

test('names, places and notes stay text; only a plain web address is a link', async () => {
  const p = await page({ keys: [
    key({ name: '<img src=x onerror=alert(1)>', note: '<script>alert(1)</script>' }),
    key({ id: 2, location: 'javascript:alert(1)' }),
    key({ id: 3, location: 'https://shop.example.com/pay?key=<the value>' }),
  ] });
  assert.ok(p.text().includes('<img src=x onerror=alert(1)>') && p.text().includes('<script>alert(1)</script>'));
  assert.equal(p.view.find((n) => ['img', 'script'].includes(n.tag)), undefined);
  const links = p.view.all((n) => n.tag === 'a');
  assert.deepEqual(links.map((n) => [n.attrs.href, n.attrs.rel]), [['https://shop.example.com/main.js', 'noopener noreferrer']]);
  assert.doesNotMatch(src.replace(/^\s*(\*|\/\/|\/\*).*$/gm, ''), /innerHTML|insertAdjacentHTML|outerHTML/);
});

test('a value is read on its own, shown, hidden and copied with one click each', async () => {
  const p = await page({ keys: [key({ has_login: true }), key({ id: 2, name: 'Other' })] });
  assert.ok(!p.text().includes('value-of') && !p.calls.some((c) => c[1].includes('reveal')), 'nothing is read before it is asked for');
  await p.press('Reveal: Stripe key in main.js');
  assert.deepEqual(p.last(), ['GET', '/api/found-secrets/1/reveal']);
  assert.ok(p.text().includes(VALUE(1)) && p.text().includes('deploy-bot') && !p.text().includes(VALUE(2)));
  assert.equal(p.document.activeElement, p.byLabel('Hide: Stripe key in main.js'), 'the keyboard stays on the button');
  await p.press('Hide: Stripe key in main.js');
  assert.ok(!p.text().includes(VALUE(1)));

  await p.press('Copy: Other');
  assert.deepEqual(p.copied, [VALUE(2)]);
  assert.ok(!p.text().includes(VALUE(2)), 'copying does not show it');
  assert.deepEqual(p.toasts.at(-1), ['success', 'Copied', 'Other']);
  assert.ok(!JSON.stringify(p.toasts).includes('value-of'));

  // Safari copies only right after the click: show it, so the next click needs no request.
  p.server.copyFails = true;
  await p.press('Copy: Other');
  assert.ok(p.text().includes(VALUE(2)));
  assert.equal(p.toasts.at(-1)[0], 'warning');
  p.server.copyFails = false;
  const asked = p.calls.length;
  await p.press('Copy: Other');
  assert.equal(p.copied.length, 2);
  assert.equal(p.calls.length, asked, 'the shown value is copied without a request');
});

test('the values leave with the page, also one that is still on its way', async () => {
  const p = await page({ keys: [key(), key({ id: 2, name: 'Other' })] });
  await p.press('Reveal: Stripe key in main.js');
  p.window.LeakedKeysPage.leave();
  assert.ok(!p.text().includes('value-of') && p.byLabel('Reveal: Stripe key in main.js'));

  p.server.hold = /reveal/;
  await p.press('Reveal: Other');
  p.window.LeakedKeysPage.leave();
  p.server.release();
  await settle();
  assert.ok(!p.text().includes('value-of'), 'a late answer is dropped');

  p.server.hold = null;
  await p.press('Reveal: Other');
  assert.ok(p.text().includes(VALUE(2)));
  p.listeners.pagehide();
  assert.ok(!p.text().includes('value-of'), 'the browser may keep a left page and show it again');

  await p.press('Reveal: Other');
  p.window.LeakedKeysPage.clearSessionState();
  assert.equal(p.text(), '', 'nothing is left for the next user of the tab');
  // Every way out of the page calls it.
  assert.match(read('pages/router-navigation.js'), /view !== 'leaked-keys' && window\.LeakedKeysPage\) window\.LeakedKeysPage\.leave\(\)/);
  assert.match(read('pages/router-core.js'), /LeakedKeysPage\.leave\(\)/);
  assert.match(read('pages/dashboard-bootstrap.js'), /LeakedKeysPage\.clearSessionState\(\)/);
});

test('status, note and delete reach the server, and the list follows', async () => {
  const p = await page({ keys: [key(), key({ id: 2, name: 'Other', status: 'unverified' }), key({ id: 3, name: 'Third', status: 'invalid' })] });
  p.statusOf('Stripe key in main.js').on.change({ target: { value: 'revoked' } });
  await settle();
  assert.deepEqual(p.last('PATCH'), ['PATCH', '/api/found-secrets/1', '{"status":"revoked"}']);
  assert.deepEqual(p.rows().map((r) => r.find((n) => n.className === 'lk-name').textContent), ['Other', 'Stripe key in main.js', 'Third']);

  await p.press('Note: Other');
  const box = p.byLabel('Note on Other');
  assert.equal(p.document.activeElement, box);
  box.value = 'Tried /me, 403';
  box.on.input({ target: box });
  p.server.fail = 'the database is away';
  await p.press('Save note');
  assert.deepEqual(p.toasts.at(-1), ['error', 'Could not save the note', 'the database is away']);
  assert.equal(p.byLabel('Note on Other').value, 'Tried /me, 403', 'what was typed is kept');
  p.server.fail = '';
  await p.press('Save note');
  assert.deepEqual(p.last('PATCH'), ['PATCH', '/api/found-secrets/2', '{"note":"Tried /me, 403"}']);
  assert.ok(p.text().includes('Note: Tried /me, 403') && !p.byLabel('Note on Other'));
  assert.equal(p.document.activeElement, p.byLabel('Note: Other'));

  // Over a slow line the next note is already open when the answer comes.
  p.server.hold = /secrets\/2$/;
  await p.press('Note: Other');
  await p.press('Save note');
  await p.press('Note: Third');
  p.byLabel('Note on Third').on.input({ target: { value: 'half written' } });
  p.server.release();
  await settle();
  assert.equal(p.byLabel('Note on Third')?.value, 'half written');
  p.server.hold = null;
  await p.press('Cancel');

  p.server.confirm = false;
  await p.press('Delete: Other');
  assert.equal(p.last('DELETE'), undefined, 'nothing is deleted without a yes');
  assert.ok(p.went.at(-1)[1].startsWith('Delete “Other”?'));
  p.server.confirm = true;
  await p.press('Delete: Other');
  assert.deepEqual(p.last('DELETE'), ['DELETE', '/api/found-secrets/2']);
  assert.ok(!p.text().includes('Other'));
  assert.equal(p.document.activeElement, p.byLabel('Reveal: Stripe key in main.js'), 'the row that took its place, not its delete button');
});

test('search, filters and pages', async () => {
  const keys = Array.from({ length: 120 }, (_, i) => key({ id: i + 1, name: `Key ${i + 1}`, program: i % 2 ? 'acme' : 'beta', status: i < 100 ? 'unverified' : 'invalid' }));
  const p = await page({ keys });
  assert.equal(p.rows().length, 50);
  assert.ok(p.text().includes('120 keys, none opens something') && p.text().includes('1 to 50 of 120') && p.text().includes('Nobody tried (100)'));
  assert.equal(p.byLabel('Previous').disabled, true);
  await p.press('Next');
  await p.press('Next');
  assert.equal(p.query().get('offset'), '100');
  assert.ok(p.text().includes('101 to 120 of 120') && p.byLabel('Next').disabled);
  p.byLabel('Search leaked keys').on.input({ target: { value: ' key 12 ' } });
  await settle();
  assert.deepEqual([p.query().get('q'), p.query().get('offset')], ['key 12', '0']);
  assert.ok(p.text().includes('2 keys found'));
  p.byLabel('Program').on.change({ target: { value: 'acme' } });
  p.byLabel('Status').on.change({ target: { value: 'valid' } });
  await settle();
  assert.deepEqual([p.query().get('program'), p.query().get('status')], ['acme', 'valid']);
  assert.ok(p.text().includes('Nothing matches'));
  assert.equal(p.byLabel('Program').value, 'acme', 'the filter is still shown');
});

test('deleting the last key of the last page goes one page back', async () => {
  const p = await page({ keys: Array.from({ length: 51 }, (_, i) => key({ id: i + 1, name: `Key ${i + 1}` })) });
  await p.press('Next');
  assert.equal(p.rows().length, 1);
  await p.press('Delete: Key 51');
  assert.equal(p.rows().length, 50);
});

test('a notice opens one key, with the way back to all', async () => {
  const p = await page({ keys: [key(), key({ id: 2, name: 'Other' })], search: '?id=2' });
  assert.equal(p.query().get('id'), '2');
  assert.equal(p.rows().length, 1);
  await p.press('Show all keys');
  assert.deepEqual(p.went.at(-1), ['url', '/leaked-keys']);
  assert.equal(p.rows().length, 2);
  const gone = await page({ keys: [key()], search: '?id=9' });
  assert.ok(gone.text().includes('This key is not here any more') && gone.byLabel('Show all keys'));
});

test('the menu entry opens the whole list, also while one key is open', async () => {
  const start = (url) => {
    const location = new URL(url, 'https://autoar.example');
    const went = [];
    const el = { style: {}, classList: { add() {}, remove() {}, contains: () => false, toggle() {} } };
    const document = { getElementById: () => el, querySelectorAll: () => [] };
    const window = { state: { view: 'overview', _me: { role: 'admin' } }, VIEWS: ['overview', 'leaked-keys'], viewTitle: (v) => v, startPolling() {},
      refreshCurrentView: () => went.push(location.pathname + location.search) };
    const history = { pushState: (s, t, u) => { location.href = new URL(u, location).href; } };
    const ctx = { window, document, location, history, console, setTimeout };
    vm.runInNewContext(read('pages/router-core.js'), ctx);
    vm.runInNewContext(read('pages/router-navigation.js'), ctx);
    window.navigateTo = window.RouterNavigationPage.navigateTo;
    return { window, went };
  };
  // What the page does with the address once the user is known.
  const line = /window\.navigateTo\(\(window\.viewForPath[^\n]*'overview'(?:, (\{[^}]*\}))?\);\n \}\n \/\/ A 401/.exec(read('pages/dashboard-bootstrap.js'));
  assert.ok(line);
  const p = start('/leaked-keys?id=2');
  p.window.navigateTo('leaked-keys', line[1] ? vm.runInNewContext(`(${line[1]})`) : undefined);
  p.window.navigateTo('leaked-keys');
  p.window.navigateTo('leaked-keys');
  assert.deepEqual(p.went, ['/leaked-keys?id=2', '/leaked-keys', '/leaked-keys']);
  const back = start('/leaked-keys?id=2');
  back.window.navigateTo('leaked-keys', { noHistory: true });
  assert.deepEqual(back.went, ['/leaked-keys?id=2']);
});

test('long places and notes are cut, and open on demand', async () => {
  const p = await page({ keys: [key({ location: 'https://shop.example.com/' + 'a'.repeat(400) + '/END' })] });
  assert.ok(!p.text().includes('/END'));
  assert.ok(p.view.find((n) => n.tag === 'a').attrs.href.endsWith('/END'), 'the link is whole');
  await p.press('More');
  assert.ok(p.text().includes('/END'));
  assert.equal(p.document.activeElement, p.byLabel('Less'));
});

test('empty, loading and failed', async () => {
  const none = await page();
  assert.ok(none.text().includes('No leaked keys yet') && none.text().includes('When a hunt finds a key or token'));
  assert.ok((await page({ hang: true })).text().includes('Loading'));
  const p = await page({ keys: [key()] });
  p.server.fail = 'the database is away';
  await p.window.loadLeakedKeysPage();
  assert.ok(p.text().includes('Could not load the leaked keys') && p.text().includes('the database is away'));
  p.server.fail = '';
  await p.press('Try again');
  assert.equal(p.rows().length, 1);
});

test('the page is in the menu next to Findings, has an address and is hidden from members', () => {
  const html = read('index.html');
  const ids = Array.from(html.matchAll(/<div class="nav-item[^"]*" id="(nav-[\w-]+)"/g), (m) => m[1]);
  assert.equal(ids[ids.indexOf('nav-findings') + 1], 'nav-leaked-keys');
  assert.match(html, /id="view-leaked-keys"/);
  assert.match(html, /src="\/ui\/pages\/leaked-keys\.js"/);
  assert.match(read('pages/app-config-state.js'), /'leaked-keys'/);
  assert.match(read('pages/navigation-ui.js'), /'leaked-keys': 'Leaked keys'/);
  assert.match(read('pages/router-core.js'), /'leaked-keys': '\/leaked-keys'/);
  assert.match(read('pages/polling.js'), /case 'leaked-keys': window\.loadLeakedKeysPage\(\)/);
  assert.match(fs.readFileSync(path.join(ui, '../api.go'), 'utf8'), /"leaked-keys", "hunts"\} \{/);
  assert.match(read('pages/dashboard-bootstrap.js'), /MEMBER_HIDDEN_VIEWS = \[[^\]]*'leaked-keys'/);
});

// A menu entry that an admin pinned is a copy of it, drawn before the role of
// the person signing in is known.
test('a member does not see a pinned entry of the admin either', () => {
  class El {
    constructor(id) { this.id = id; this.style = { display: '' }; this.dataset = {}; this.children = []; this.className = ''; }
    get classList() { return { add: () => {}, remove: () => {}, contains: () => false, toggle: () => {} }; }
    cloneNode() { return new El(this.id); }
    querySelector() { return null; }
    querySelectorAll() { return this.children.map((c) => Object.assign(c, { remove: () => { this.children = this.children.filter((x) => x !== c); } })); }
    appendChild(c) { this.children.push(c); return c; }
    setAttribute() {} removeAttribute() {} addEventListener() {}
  }
  const els = {};
  const document = { getElementById: (id) => (els[id] = els[id] || new El(id)), querySelectorAll: () => [], createElement: () => new El('') };
  const localStorage = { getItem: (k) => (k === 'autoar.sidebar.pins' ? '["nav-findings","nav-leaked-keys"]' : null), setItem() {} };
  const window = { state: {} };
  const ctx = { window, document, localStorage, console };
  vm.runInNewContext(read('pages/sidebar-customize.js'), ctx);
  vm.runInNewContext(read('pages/dashboard-bootstrap.js'), ctx);
  const pinned = () => document.getElementById('nav-pinned').children.map((c) => c.id);
  window.SidebarCustomize.init();
  assert.deepEqual(pinned(), ['nav-findings-pin', 'nav-leaked-keys-pin']);
  window.DashboardBootstrapPage.applyRoleNav({ role: 'member' });
  assert.deepEqual(pinned(), ['nav-findings-pin']);
  window.DashboardBootstrapPage.applyRoleNav({ role: 'admin' });
  assert.deepEqual(pinned(), ['nav-findings-pin', 'nav-leaked-keys-pin']);
});
