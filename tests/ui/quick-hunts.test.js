// Quick hunts page: addresses that wait for a yes or a no, everything else below, and the
// settings. Addresses, programs, reasons and facts come from targets and platforms, so the
// tests feed hostile text and look for what became of it.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
const frame = read('index.html').match(/<div class="view" id="view-quick-hunts">[\s\S]*?<!-- \/view-quick-hunts -->/)[0];
const API = '/api/hunt/engine/quick';
const EVIL = '"><img src=x onerror=alert(1)>';
const now = Math.floor(Date.now() / 1000);
const plain = (html) => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
const same = (a, b, msg) => assert.deepEqual(JSON.parse(JSON.stringify(a)), b, msg); // the page's objects are from another realm
const hunt = (over = {}) => ({
  id: 7, target: 'new.example.com', kind: 'subdomain', state: 'waiting', platform: 'bc', handle: 'acme', program: 'Acme', program_url: 'https://bugcrowd.com/acme',
  reason: 'The certificate is older than the name.', facts: [{ label: 'First seen by AutoAR', value: '30 Dec 2026' }], task_id: 0, decided_by: '', created_at: now - 60, changed_at: now - 30, started_at: 0, ended_at: 0, findings: {}, ...over,
});

// page opens the page over a pretend server that holds rows. Its parts keep the HTML that is
// written into them. An Error among the answers is thrown.
async function page({ rows = [], settings = {}, ready = '', answers = {}, total, open = true } = {}) {
  const calls = [];
  const toasts = [];
  const went = [];
  const parts = {};
  const element = (more) => ({
    on: {}, dataset: {}, attrs: {}, hidden: false, disabled: false, innerHTML: '', textContent: '', value: '', contains: () => false, querySelector: () => null, focus() { went.push(`focus ${this.id || this.name || ''}`); },
    setAttribute(k, v) { this.attrs[k] = v; }, addEventListener(type, fn) { this.on[type] = fn; }, classList: { add() {} }, ...more,
  });
  const byId = (id) => {
    if (!parts[id]) {
      const tag = frame.match(new RegExp(`<[^>]* id="${id}"[^>]*>`)) || (id === 'view-quick-hunts' ? [''] : null);
      assert.ok(tag, `index.html has no ${id}`);
      parts[id] = element({ id, hidden: / hidden>/.test(tag[0]) });
    }
    return parts[id];
  };
  const sets = Array.from(frame.matchAll(/<(input|select)[^>]* data-qh-set="([^"]+)" disabled>/g), ([, tag, qhSet]) => element({ type: tag === 'input' ? 'checkbox' : 'select-one', dataset: { qhSet }, disabled: true }));
  let dialog = null;
  const newDialog = () => {
    const inside = { form: element({ elements: { program: element({ name: 'program' }), target: element({ name: 'target' }) } }), '.ff-err': element({ hidden: true }), '[type="submit"]': element(), '.tk-suggest': element({ hidden: true }) };
    dialog = element({ querySelector: (sel) => inside[sel], showModal() { this.open = true; }, close() { this.open = false; this.on.close(); }, remove() { dialog = null; } });
    return dialog;
  };
  const document = {
    addEventListener() {}, activeElement: null, body: { appendChild() {} }, createElement: newDialog,
    getElementById: byId, querySelector: () => null, querySelectorAll: (sel) => (sel === '[data-qh-set]' ? sets : []),
  };
  const server = { rows, ready, total, settings: { subdomains: true, scope: false, at_once: 1, skip: [], by: 'tester', ...settings } };
  const api = (method) => async (url, body) => {
    calls.push(body ? [`${method} ${url}`, JSON.parse(JSON.stringify(body))] : `${method} ${url}`);
    const [at, query] = url.split('?');
    const answer = answers[`${method} ${at}`];
    if (typeof answer === 'function') return answer(url, body);
    if (answer instanceof Error) throw answer;
    if (answer) return answer;
    if (method !== 'GET') { if (at.endsWith('/settings')) Object.assign(server.settings, body); return { message: `answer to ${at.replace(API, '')}` }; }
    const q = new URLSearchParams(query);
    const counts = { waiting: 0, checking: 0, queued: 0, running: 0, done: 0, skipped: 0, failed: 0 };
    server.rows.forEach((x) => { counts[x.state] += 1; });
    const found = server.rows.filter((x) => (!q.get('state') || x.state === q.get('state')) && x.target.includes(q.get('q') || ''));
    const from = Number(q.get('offset'));
    return JSON.parse(JSON.stringify({ settings: server.settings, ready: server.ready, counts, total: server.total ?? found.length, items: found.slice(from, from + Number(q.get('limit'))) }));
  };
  const timers = [];
  const window = {
    state: { view: 'quick-hunts', _me: { role: 'member' } }, addEventListener() {}, removeEventListener() {}, confirm: () => assert.fail('asked'),
    apiFetch: api('GET'), apiPost: api('POST'), apiPut: api('PUT'), showToast: (...a) => toasts.push(a.filter(Boolean).join(' | ')), navigateTo: (view) => went.push(`${view} ${window.state._settingsTab || ''}`),
    HuntEnginePage: { quickWaiting: (n) => { p.badge = n; } },
  };
  class FormData { constructor(form) { this.form = form; } get(name) { return this.form.values[name]; } }
  const ctx = vm.createContext({
    window, document, location: { pathname: '/quick-hunts', search: '' }, history: {}, localStorage: { getItem: () => null, setItem() {} }, URL, URLSearchParams, FormData, console,
    setTimeout: (fn) => timers.push(fn), clearTimeout: (n) => { timers[n - 1] = null; }, setInterval() {}, clearInterval() {},
  });
  for (const f of ['html-escape.js', 'ui-helpers.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  Object.assign(window, { esc: window.HtmlEscapePage.esc, timeAgo: () => '2h ago', uiIcon: (name) => `<svg data-icon="${name}"></svg>` });
  for (const f of ['tasks.js', 'hunt-accounts.js', 'quick-hunts.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  const settle = async () => { for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r)); };
  const all = () => `${frame}${Object.values(parts).map((el) => el.innerHTML).join('')}`;
  const p = {
    window, calls, toasts, went, server, answers, part: byId, settle, all,
    html: (id) => byId(id).innerHTML,
    text: (id) => (byId(id).hidden ? '(hidden)' : plain(byId(id).innerHTML)),
    dialog: () => dialog,
    set: (name) => sets.find((el) => el.dataset.qhSet === name),
    // press clicks a control, which has to be there and not switched off.
    press: async (qh, id, more = {}) => {
      const tag = all().match(new RegExp(`<(?:button|a)[^>]* data-qh="${qh}"${id === undefined ? '' : ` data-id="${id}"`}[^>]*>`)) || assert.fail(`no control ${qh} ${id ?? ''}`);
      const [, own] = tag[0].match(/ id="([^"]+)"/) || []; // one of the frame, which starts switched off
      if (own) assert.equal(byId(own).disabled, false); else assert.doesNotMatch(tag[0], / disabled/);
      const e = { detail: 1, ...more, target: { closest: () => ({ dataset: { qh, id: id === undefined ? undefined : String(id) }, getAttribute: () => (tag[0].match(/ href="([^"]*)"/) || [])[1] ?? null }) }, preventDefault() { this.stopped = true; } };
      byId('view-quick-hunts').on.click(e);
      await settle();
      return e;
    },
    change: async (name, value) => {
      const el = p.set(name);
      if (el.type === 'checkbox') el.checked = value; else el.value = value;
      byId('view-quick-hunts').on.change({ target: el });
      await settle();
    },
    // type writes into a field and lets the wait after it pass.
    type: async (el, value) => {
      el.value = value;
      el.on.input({ target: el });
      timers.splice(0).forEach((fn) => fn && fn());
      await settle();
    },
    pick: async (box, i) => { box.onclick({ target: { closest: () => ({ dataset: { i: String(i) } }) } }); await settle(); },
    submit: async (values) => {
      const form = dialog.querySelector('form');
      form.values = values;
      await form.on.submit({ preventDefault() {} });
      await settle();
    },
  };
  if (open) { window.QuickHuntsPage.load(); await settle(); }
  return p;
}
const gets = (p) => p.calls.filter((c) => typeof c === 'string');
const sent = (p) => p.calls.filter((c) => typeof c !== 'string');

test('what waits for a decision is a card with its reason and facts, and the rest a table', async () => {
  const p = await page({ rows: [hunt(), hunt({ id: 8, target: 'app.example.com', kind: 'scope', state: 'done', platform: 'h1', task_id: 12, reason: 'Added today.', findings: { critical: 0, high: 1, low: 1200 } })] });
  same(p.calls, [`GET ${API}?state=waiting&limit=50&offset=0`, `GET ${API}?state=&q=&limit=50&offset=0`]);
  assert.equal(p.text('qh-asks'), 'Waiting for your decision 1 new.example.com Acme on Bugcrowd · New subdomain · 2h ago The certificate is older than the name. First seen by AutoAR 30 Dec 2026 Run it Skip');
  assert.match(p.html('qh-asks'), /<a href="https:\/\/new\.example\.com\/" target="_blank" rel="noopener noreferrer">new\.example\.com/);
  assert.match(p.html('qh-asks'), /<a href="https:\/\/bugcrowd\.com\/acme" target="_blank" rel="noopener noreferrer" dir="auto">Acme<\/a>/);
  assert.equal(p.text('qh-list'), 'Address Program State Why Findings When app.example.com New in scope Acme on HackerOne Done Added today. 1 High 1,200 Low 2h ago Run again', 'the waiting one is not in the table again');
  assert.equal(p.html('qh-list').match(/<a href="\/hunts\/function\/tasks\/detail\/\?id=12" data-hunt-link/g).length, 2);
  assert.equal(p.text('qh-tabs'), 'All 1 Running Queued Checking Done 1 Skipped Failed');
  assert.equal(p.badge, 1);
  assert.equal(p.text('qh-ready'), '(hidden)');
  assert.equal(p.text('qh-pager'), '(hidden)');
});

test('each state says itself in a word and offers what can be done', async () => {
  const states = ['running', 'queued', 'checking', 'done', 'skipped', 'failed'];
  const p = await page({ rows: states.map((state, i) => hunt({ id: i + 1, target: `${state}.example.com`, state, reason: '', kind: 'manual', task_id: ['running', 'done', 'failed'].includes(state) ? 20 + i : 0, decided_by: state === 'skipped' ? 'tester' : '' })) });
  const rows = Array.from(p.html('qh-list').matchAll(/<tr class="eg-tr">([\s\S]*?)<\/tr>/g), (m) => plain(m[1]).replace(' Added by hand Acme on Bugcrowd', ''));
  assert.deepEqual(rows, [
    'running.example.com Running Open AutoAi run 2h ago', 'queued.example.com Queued 2h ago Skip', 'checking.example.com Checking 2h ago Skip',
    'done.example.com Done No findings 2h ago Run again', 'skipped.example.com Skipped 2h ago Run it', 'failed.example.com Failed Open AutoAi run 2h ago Run again',
  ]);
  assert.match(p.html('qh-list'), /title="Decided by tester"/);
  assert.equal(p.html('qh-list').match(/data-hunt-link/g).length, 6, 'the three with a run link to it, by name and by findings');
  assert.equal(p.text('qh-asks'), '(hidden)');
});

test('what targets and platforms wrote stays text', async () => {
  const bad = { target: `a${EVIL}`, kind: `b${EVIL}`, platform: `c${EVIL}`, handle: `d${EVIL}`, program: `e${EVIL}`, program_url: `javascript:alert(1)//${EVIL}`, reason: `f${EVIL}`, facts: [{ label: `g${EVIL}`, value: `h${EVIL}` }, null, {}], decided_by: `i${EVIL}`, task_id: `3${EVIL}` };
  const p = await page({ ready: `r${EVIL}`, settings: { skip: [`h1 s${EVIL}`, EVIL] }, rows: [hunt({ ...bad, id: 1 }), hunt({ ...bad, id: 2, state: 'done' }), hunt({ ...bad, id: 3, state: 'skipped', target: 'javascript:alert(1)' }), hunt({ ...bad, id: 4, state: 'failed', target: `https://x.example.com/${EVIL}` })] });
  for (const id of ['qh-ready', 'qh-asks', 'qh-list', 'qh-skip-list', 'qh-tabs']) assert.doesNotMatch(p.html(id), /<img|href="javascript|="[^"]*"[^\s>]/, id);
  assert.match(p.text('qh-asks'), /a&quot;&gt;&lt;img .* e&quot;.* f&quot;.* g&quot;.* h&quot;/);
  assert.doesNotMatch(p.html('qh-asks'), /<a /, 'nothing in it is a web address');
  assert.match(p.text('qh-list'), /javascript:alert\(1\)/);
  assert.doesNotMatch(p.html('qh-list'), /href="https/);
  const failed = await page({ answers: { [`GET ${API}`]: new Error(`no ${EVIL}`) } });
  assert.match(failed.text('qh-list'), /^The quick runs could not be loaded no &quot;&gt;&lt;img/);
});

test('a yes and a no are sent once, and the card leaves', async () => {
  const p = await page({ rows: [hunt(), hunt({ id: 8, target: 'two.example.com' })] });
  let answer;
  p.answers[`POST ${API}/7/decide`] = () => new Promise((resolve) => { answer = resolve; });
  await p.press('hunt', 7);
  same(sent(p), [[`POST ${API}/7/decide`, { hunt: true }]]);
  assert.equal(p.html('qh-asks').match(/data-id="7" disabled/g).length, 2, 'both buttons wait for the answer');
  const before = p.calls.length;
  await p.window.QuickHuntsPage.refresh();
  assert.equal(p.calls.length, before, 'the polling waits too');
  p.server.rows[0].state = 'queued';
  answer({ message: 'new.example.com is in the queue.' });
  await p.settle();
  assert.deepEqual(p.toasts, ['success | new.example.com is in the queue.']);
  assert.doesNotMatch(p.html('qh-asks'), /new\.example\.com/);
  assert.match(p.text('qh-list'), /new\.example\.com .* Queued/);
  assert.equal(p.badge, 1);
  await p.press('skip', 8, { detail: 2 });
  assert.equal(sent(p).length, 1, 'the second half of a double click does nothing');
  p.server.rows[1].state = 'skipped';
  await p.press('skip', 8);
  same(sent(p)[1], [`POST ${API}/8/decide`, { hunt: false }]);
  assert.equal(p.text('qh-asks'), '(hidden)');
  await p.press('hunt', 8); // now from the table
  same(sent(p)[2], [`POST ${API}/8/decide`, { hunt: true }]);
});

test('a decision that fails says why and can be taken again', async () => {
  const p = await page({ rows: [hunt()], answers: { [`POST ${API}/7/decide`]: new Error('This program is on the list Never on.') } });
  await p.press('hunt', 7);
  await p.press('skip', 7);
  assert.deepEqual(p.toasts, ['error | The quick run was not started | This program is on the list Never on.', 'error | The address was not skipped | This program is on the list Never on.']);
  assert.doesNotMatch(p.html('qh-asks'), / disabled/);
  // The list cannot be read again either: the buttons work all the same.
  p.answers[`GET ${API}`] = new Error('offline');
  await p.press('hunt', 7);
  assert.doesNotMatch(p.html('qh-asks'), / disabled/);
});

test('new cards come behind the others, so none slides under a click', async () => {
  const p = await page({ rows: [hunt({ id: 1, target: 'one.example.com' }), hunt({ id: 2, target: 'two.example.com' })] });
  const order = () => Array.from(p.html('qh-asks').matchAll(/data-qh="hunt" data-id="(\d+)"/g), (m) => Number(m[1]));
  p.server.rows.unshift(hunt({ id: 4 }), hunt({ id: 3 }));
  await p.window.QuickHuntsPage.refresh();
  assert.deepEqual(order(), [1, 2, 4, 3]);
  const many = await page({ rows: Array.from({ length: 1052 }, (_, i) => hunt({ id: i + 1 })) });
  assert.match(many.text('qh-asks'), /^Waiting for your decision 1,052 .* 1,002 more after these\.$/);
});

test('the settings are saved at once and come back when that fails', async () => {
  const p = await page();
  const shown = () => [p.set('subdomains').checked, p.set('scope').checked, p.set('at_once').value, p.set('scope').disabled, p.set('hits').checked];
  assert.deepEqual(shown(), [true, false, '1', false, false]);
  await p.change('scope', true);
  await p.change('subdomains', false);
  await p.change('at_once', '4');
  await p.change('hits', true);
  same(sent(p), [[`PUT ${API}/settings`, { scope: true }], [`PUT ${API}/settings`, { subdomains: false }], [`PUT ${API}/settings`, { at_once: 4 }], [`PUT ${API}/settings`, { hits: true }]]);
  assert.deepEqual(shown(), [false, true, '4', false, true]);
  assert.deepEqual(p.toasts, []);
  p.answers[`PUT ${API}/settings`] = new Error('Not now.');
  await p.change('scope', false);
  assert.deepEqual(shown(), [false, true, '4', false, true]);
  assert.deepEqual(p.toasts, ['error | Not saved | Not now.']);
});

test('programs are put on Never on from the list or by hand, and taken off', async () => {
  const p = await page({ settings: { skip: ['h1 acme'] }, answers: { 'GET /api/tasks/programs': { programs: [{ name: 'Globex Bank', handle: 'globex', platform: 'bc' }, { name: 'Umbrella', handle: 'umb', platform: 'cantina' }] } } });
  const never = () => p.part('qh-never').textContent;
  assert.equal(never(), 'Never on 1 program');
  await p.press('never');
  assert.equal(p.part('qh-skip').hidden, false);
  assert.equal(p.part('qh-never').attrs['aria-expanded'], 'true');
  assert.equal(p.text('qh-skip-list'), 'acme HackerOne');
  const field = p.part('qh-skip-in');
  await p.type(field, 'gl');
  assert.equal(p.text('qh-skip-hits'), 'Globex Bank Bugcrowd Umbrella Cantina');
  await p.window.QuickHuntsPage.refresh();
  assert.deepEqual([field.value, p.part('qh-skip').hidden, p.part('qh-skip-hits').hidden], ['gl', false, false], 'the polling leaves the editor alone');
  await p.pick(p.part('qh-skip-hits'), 0);
  same(sent(p).at(-1), [`PUT ${API}/settings`, { skip: ['h1 acme', 'bc globex'] }]);
  assert.deepEqual([field.value, p.part('qh-skip-hits').hidden, never()], ['', true, 'Never on 2 programs']);
  const add = async (text) => { field.value = text; p.part('qh-skip-form').on.submit({ preventDefault() {} }); await p.settle(); };
  await add('  YWH   my program ');
  same(sent(p).at(-1)[1], { skip: ['h1 acme', 'bc globex', 'ywh my program'] });
  const before = sent(p).length;
  await add('h1 acme');
  for (const wrong of ['', 'acme', 'nowhere acme', 'constructor acme']) await add(wrong);
  assert.equal(sent(p).length, before, 'one that is there and one that is none are not sent');
  assert.equal(p.toasts.length, 4);
  assert.equal(p.toasts[0], 'error | Not added | Choose a program from the list, or type its platform and handle, like h1 acme.');
  await p.press('unskip', 0);
  await p.press('unskip', 0);
  await p.press('unskip', 0);
  same(sent(p).slice(-3).map((c) => c[1].skip), [['bc globex', 'ywh my program'], ['ywh my program'], []]);
  assert.equal(never(), 'Never on');
  await p.press('never');
  assert.equal(p.part('qh-skip').hidden, true);
});

test('a quick hunt by hand asks for program and address', async () => {
  const p = await page({ answers: { 'GET /api/tasks/programs': { programs: [{ name: 'Acme', handle: 'acme', platform: 'h1' }] } } });
  await p.press('add');
  const { program } = p.dialog().querySelector('form').elements;
  await p.type(program, 'ac');
  await p.pick(p.dialog().querySelector('.tk-suggest'), 0);
  assert.equal(program.value, 'h1 acme');
  assert.equal(p.went.at(-1), 'focus target');
  await p.submit({ program: 'Acme', target: 'app.example.com' });
  assert.match(p.dialog().querySelector('.ff-err').textContent, /^Choose a program from the list/);
  p.answers[`POST ${API}`] = new Error('app.example.com is not in the scope of Acme.');
  await p.submit({ program: 'h1 acme', target: 'app.example.com' });
  assert.equal(p.dialog().querySelector('.ff-err').textContent, 'app.example.com is not in the scope of Acme.');
  p.answers[`POST ${API}`] = { id: 8, message: 'app.example.com is in the queue.' };
  const before = gets(p).length;
  await p.submit({ program: 'h1 acme', target: ' app.example.com ' });
  same(sent(p).at(-1), [`POST ${API}`, { platform: 'h1', handle: 'acme', target: 'app.example.com' }]);
  assert.equal(p.dialog(), null);
  assert.deepEqual(p.toasts, ['success | app.example.com is in the queue.']);
  assert.equal(gets(p).length, before + 2, 'the page is read again');
});

test('tabs, search and pages', async () => {
  const p = await page({ rows: Array.from({ length: 120 }, (_, i) => hunt({ id: i + 1, target: `n${i}.example.com`, state: i < 110 ? 'done' : 'failed' })) });
  assert.equal(p.text('qh-tabs'), 'All 120 Running Queued Checking Done 110 Skipped Failed 10');
  assert.equal(p.text('qh-pager'), 'Page 1 of 3 ‹ ›');
  const last = () => p.calls.at(-1).slice(`GET ${API}?`.length);
  await p.press('page', 'on');
  await p.press('page', 'on');
  assert.equal(last(), 'state=&q=&limit=50&offset=100');
  assert.equal(p.text('qh-pager'), 'Page 3 of 3 ‹ ›');
  p.server.rows.length = 90; // the page is gone when it is read again
  await p.window.QuickHuntsPage.refresh();
  assert.equal(last(), 'state=&q=&limit=50&offset=50');
  assert.equal(p.text('qh-pager'), 'Page 2 of 2 ‹ ›');
  await p.press('tab', 'failed');
  assert.equal(last(), 'state=failed&q=&limit=50&offset=0');
  assert.match(p.html('qh-tabs'), /data-id="failed" aria-current="true"/);
  assert.equal(p.text('qh-list'), 'No quick run has failed.');
  await p.press('tab', 'all');
  await p.type(p.part('qh-search'), ' n7 & ');
  assert.equal(last(), 'state=&q=n7+%26&limit=50&offset=0');
  assert.equal(p.text('qh-list'), 'No quick run matches.');
});

test('an empty page says what will be here and how to switch it on', async () => {
  const none = await page({ settings: { subdomains: false } });
  assert.equal(none.text('qh-list'), 'No quick runs yet Switch on New subdomains, New scope or Nuclei hits, and what AutoAR finds and tests appears here. Or start one yourself with Quick run.');
  assert.equal((await page()).text('qh-list'), 'No quick runs yet AutoAR looks for new live subdomains. What it finds appears here.');
  assert.equal((await page({ settings: { scope: true } })).text('qh-list'), 'No quick runs yet AutoAR looks for new live subdomains and addresses newly added to a scope. What it finds appears here.');
  assert.equal((await page({ settings: { scope: true, hits: true } })).text('qh-list'), 'No quick runs yet AutoAR looks for new live subdomains, addresses newly added to a scope, and high and critical nuclei hits. What it finds appears here.');
  assert.equal((await page({ rows: [hunt()] })).text('qh-list'), 'No other quick runs yet.');
});

test('why no quick hunt can start is on top, with the way to Settings', async () => {
  const p = await page({ ready: 'Quick runs use OpenScale. Save its API key in Settings, AI Providers.' });
  assert.equal(p.text('qh-ready'), 'Quick runs use OpenScale. Save its API key in Settings, AI Providers. Open Settings');
  assert.equal((await p.press('settings', undefined, { metaKey: true })).stopped, undefined, 'the browser opens a tab of its own');
  assert.equal((await p.press('settings')).stopped, true);
  assert.deepEqual(p.went, ['settings ai']);
  p.server.ready = '';
  await p.window.QuickHuntsPage.refresh();
  assert.equal(p.text('qh-ready'), '(hidden)');
});

test('a list that cannot be read says so, and the polling keeps what is there', async () => {
  const p = await page({ rows: [hunt({ state: 'done' })], answers: { [`GET ${API}`]: new Error('offline') } });
  assert.equal(p.text('qh-list'), 'The quick runs could not be loaded offline Try again');
  const answer = p.answers[`GET ${API}`];
  delete p.answers[`GET ${API}`];
  await p.press('retry');
  assert.match(p.text('qh-list'), /new\.example\.com/);
  p.answers[`GET ${API}`] = answer;
  await p.window.QuickHuntsPage.refresh();
  assert.match(p.text('qh-list'), /new\.example\.com/);
  await p.press('tab', 'done');
  assert.match(p.text('qh-list'), /could not be loaded/, 'but who asks gets the reason');
});

test('an answer from before a change is not shown after it, and signing out empties the page', async () => {
  const p = await page({ rows: [hunt()] });
  const late = [];
  p.answers[`GET ${API}`] = () => new Promise((resolve) => late.push(resolve));
  p.window.QuickHuntsPage.refresh();
  await p.settle();
  delete p.answers[`GET ${API}`];
  p.server.rows[0].state = 'queued';
  await p.press('hunt', 7);
  late.forEach((resolve) => resolve({ settings: {}, ready: '', counts: { waiting: 1 }, total: 1, items: [hunt()] }));
  await p.settle();
  assert.equal(p.text('qh-asks'), '(hidden)');
  p.part('qh-skip-in').value = 'h1 mine';
  p.window.QuickHuntsPage.clearSessionState();
  for (const id of ['qh-asks', 'qh-list', 'qh-tabs', 'qh-skip-list']) assert.equal(p.html(id), '', id);
  assert.equal(p.part('qh-skip-in').value, '');
  assert.match(read('pages/dashboard-bootstrap.js'), /QuickHuntsPage\.clearSessionState\(\)/);
});

test('the dashboard opens the page, reads it again while it is open, and finds it in the search', () => {
  const polling = read('pages/polling.js');
  assert.match(polling, /if \(state\.view === 'quick-hunts'\) await window\.QuickHuntsPage\.refresh\(\);/);
  assert.match(polling, /case 'quick-hunts': window\.QuickHuntsPage\.load\(\); break;/);
  assert.match(read('index.html'), /<script defer src="\/ui\/pages\/quick-hunts\.js"><\/script>/);
  assert.match(read('pages/global-search.js'), /url: '\/ui\/quick-hunts', title: 'Quick runs'/);
});
