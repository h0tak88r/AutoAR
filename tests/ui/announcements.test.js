// Announcements page: other people's titles and bodies are only ever text, and
// the filters, read marks and sync button talk to the API.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const src = fs.readFileSync(path.join(ui, 'pages/announcements.js'), 'utf8');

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
  replaceChildren(...c) { this.children = []; c.forEach((x) => this.appendChild(x)); }
  all(fn, out = []) { this.children.forEach((c) => { if (fn(c)) out.push(c); c.all(fn, out); }); return out; }
  find(fn) { return this.all(fn)[0]; }
  contains(n) { return n === this || this.children.some((c) => c.contains(n)); }
  querySelector(tag) { return this.find((n) => n.tag === tag) || null; }
  focus() { Node.document.activeElement = this; }
}

const settle = () => new Promise((r) => setTimeout(r, 5));

async function page({ items = [], status = {}, programs = [], failStatus = false, hang = false } = {}) {
  const view = new Node('div');
  const head = new Node('head');
  const calls = [];
  const document = {
    head,
    getElementById: (id) => (id === 'view-announcements' ? view : head.children.find((c) => c.id === id) || null),
    createElement: (tag) => new Node(tag),
    createTextNode: (t) => new Node('#text', t),
  };
  Node.document = document;
  const toasts = [];
  const timers = []; // the long ones, run by hand
  const server = { failStatus, status: { accounts: [], last_sync: 1766361600, syncing: false, has_account: true, every_minutes: 30, ...status } };
  const window = {
    state: { view: 'announcements' },
    timeAgo: () => '5m ago',
    showToast: (...a) => toasts.push(a),
    apiFetch: async (u) => {
      calls.push(['GET', u]);
      if (server.fail) throw new Error(server.fail);
      if (hang) return new Promise(() => {});
      if (u === '/api/announcements/status') { if (server.failStatus) throw new Error('down'); return server.status; }
      return { items, total: server.total || items.length, unread: items.filter((i) => !i.read).length, programs, newest: 7 };
    },
    apiPost: async (u, body) => {
      calls.push(['POST', u, JSON.stringify(body)]);
      if (server.fail) throw new Error(server.fail);
      return { unread: 0, started: true };
    },
  };
  vm.runInNewContext(src, { window, document, console, URLSearchParams, setTimeout: (fn, ms) => (ms < 1000 ? setTimeout(fn, 0) : timers.push(fn)), clearTimeout: (id) => { if (typeof id === 'number') delete timers[id - 1]; else clearTimeout(id); }, Date });
  const loaded = window.loadAnnouncementsPage();
  if (!hang) await loaded;
  return {
    view, calls, window, server, toasts, document,
    fire: () => timers.splice(0, timers.length, ...timers.map(() => undefined)).forEach((fn) => fn && fn()),
    byLabel: (label) => view.find((n) => n.tag === 'button' && n.textContent === label),
    articles: () => view.all((n) => n.tag === 'article'),
  };
}

const item = (over) => ({ id: 1, platform: 'bc', program_handle: 'acme', program_name: 'Acme', title: 'New scope', body: 'Two hosts', author: 'Pat',
  url: 'https://bugcrowd.com/engagements/acme', published_at: 1766361600, first_seen_at: 1766361700, read: false, ...over });

test('titles and bodies stay text and only https links are made', async () => {
  const p = await page({ items: [
    item({ title: '<img src=x onerror=alert(1)>', body: '<script>alert(1)</script>' }),
    item({ id: 2, url: 'javascript:alert(1)', program_name: '<b>x</b>', read: true }),
  ] });
  const [a, b] = p.articles();
  assert.ok(a.textContent.includes('<img src=x onerror=alert(1)>'));
  assert.ok(a.textContent.includes('<script>alert(1)</script>'));
  assert.equal(p.view.find((n) => ['img', 'script', 'b'].includes(n.tag)), undefined, 'no markup from the text');
  const link = a.find((n) => n.tag === 'a');
  assert.equal(link.attrs.href, 'https://bugcrowd.com/engagements/acme');
  assert.equal(link.attrs.rel, 'noopener noreferrer');
  assert.equal(b.find((n) => n.tag === 'a'), undefined, 'a javascript: address is not a link');
  assert.doesNotMatch(src.replace(/^\s*(\*|\/\/|\/\*).*$/gm, ''), /innerHTML|insertAdjacentHTML|outerHTML/);
});

test('unread marker, mark one and mark all', async () => {
  const p = await page({ items: [item(), item({ id: 2, read: true })] });
  const [a, b] = p.articles();
  assert.ok(a.className.includes('unread') && a.textContent.includes('Unread'));
  assert.ok(!b.className.includes('unread'));
  p.byLabel('Mark read').on.click();
  await settle();
  assert.deepEqual(p.calls.at(-1), ['POST', '/api/announcements/read', '{"ids":[1]}']);
  assert.ok(!p.articles()[0].className.includes('unread'));

  const q = await page({ items: [item()] });
  q.byLabel('Mark all read').on.click();
  await settle();
  assert.deepEqual(q.calls.at(-1), ['POST', '/api/announcements/read', '{"all":true,"up_to":7}']);
  assert.equal(q.byLabel('Mark all read').disabled, true);

  const r = await page({ items: [item()] });
  r.server.fail = 'nope';
  r.byLabel('Mark read').on.click();
  await settle();
  assert.equal(r.toasts.length, 1);
  assert.ok(r.articles()[0].className.includes('unread'), 'a failed call leaves it unread');
});

test('a long body starts folded; opening it marks it read', async () => {
  const p = await page({ items: [item({ body: 'x'.repeat(600) + 'END' })] });
  assert.ok(!p.articles()[0].textContent.includes('END'));
  p.byLabel('Show more').on.click();
  await settle();
  assert.ok(p.articles()[0].textContent.includes('END'));
  assert.deepEqual(p.calls.at(-1), ['POST', '/api/announcements/read', '{"ids":[1]}']);
  assert.ok(p.byLabel('Show less'));
});

test('search, program, unread and paging reach the API', async () => {
  const p = await page({ items: [item()], programs: [{ platform: 'bc', program: 'acme', name: 'Acme', count: 1 }] });
  const last = () => new URL(p.calls.filter((c) => c[1].startsWith('/api/announcements?')).at(-1)[1], 'https://x.example').searchParams;
  p.server.total = 120;
  p.view.find((n) => n.attrs.type === 'search').on.input({ target: { value: ' a&b ' } });
  await settle();
  assert.equal(last().get('q'), 'a&b');
  const program = p.view.find((n) => n.tag === 'select' && n.attrs['aria-label'] === 'Program');
  assert.ok(program.textContent.includes('Acme (1)'));
  program.on.change({ target: { value: 'bc/acme' } });
  await settle();
  assert.equal(last().get('platform'), 'bc');
  assert.equal(last().get('program'), 'acme');
  p.byLabel('Older').on.click();
  await settle();
  assert.equal(last().get('offset'), '50');
  p.view.find((n) => n.attrs.type === 'checkbox').on.change({ target: { checked: true } });
  await settle();
  assert.equal(last().get('unread'), '1');
  assert.equal(last().get('offset'), '0', 'a new filter starts at the first page');
});

test('reading some of the unread ones does not make the next page skip others', async () => {
  const p = await page({ items: Array.from({ length: 50 }, (_, i) => item({ id: i + 1 })) });
  const offset = () => new URL(p.calls.filter((c) => c[1].startsWith('/api/announcements?')).at(-1)[1], 'https://x.example').searchParams.get('offset');
  p.server.total = 120;
  p.view.find((n) => n.attrs.type === 'checkbox').on.change({ target: { checked: true } });
  await settle();
  for (let i = 0; i < 3; i++) { p.byLabel('Mark read').on.click(); await settle(); }
  p.byLabel('Older').on.click();
  await settle();
  assert.equal(offset(), '47', 'three left the unread list, so the next one is at 47');
});

test('sync button, last sync and account errors', async () => {
  const p = await page({ items: [item()], status: { accounts: [
    { platform: 'bc', account: 'main', source: 'api', error: 'this API token was revoked' },
    { platform: 'bc', account: 'second', source: 'session', next_at: Date.now() / 1000 + 900 }] } });
  assert.ok(p.view.textContent.includes('Last sync 5m ago'));
  assert.ok(p.view.textContent.includes('Bugcrowd main: this API token was revoked'));
  assert.ok(p.view.textContent.includes('Bugcrowd second has no API token'));
  p.server.status = { ...p.server.status, syncing: true, accounts: [{ platform: 'bc', account: 'main', source: 'api', due: 500, checked: 12 }] };
  p.byLabel('Sync now').on.click();
  await settle();
  assert.ok(p.calls.some((c) => c[0] === 'POST' && c[1] === '/api/announcements/sync'));
  assert.equal(p.byLabel('Syncing…').disabled, true);
  assert.ok(p.view.textContent.includes('read 12 of 500 programs'));

  const none = await page({ status: { has_account: false } });
  assert.ok(none.view.textContent.includes('No Bugcrowd account is saved'));
  assert.equal(none.byLabel('Sync now').disabled, true);
});

test('a lost connection during a sync does not leave the button stuck', async () => {
  const p = await page({ status: { syncing: true } });
  p.server.fail = 'Failed to fetch';
  p.fire();
  await settle();
  assert.equal(p.byLabel('Syncing…').disabled, true);
  p.server.fail = '';
  p.server.status = { ...p.server.status, syncing: false };
  p.fire();
  await settle();
  assert.equal(p.byLabel('Sync now').disabled, false, 'the page asked again once the server was back');
});

test('a status that never came is said and asked for again', async () => {
  const p = await page({ items: [item()], failStatus: true });
  assert.ok(p.view.textContent.includes('Could not read the sync status'));
  p.server.failStatus = false;
  p.fire();
  await settle();
  assert.ok(p.view.textContent.includes('Last sync 5m ago'));
});

test('the keyboard focus stays on the announcement it was on', async () => {
  const p = await page({ items: [item({ id: 1 }), item({ id: 2, body: 'x'.repeat(600) })] });
  const more = p.byLabel('Show more');
  more.focus();
  more.on.click();
  await settle();
  assert.equal(p.document.activeElement, p.byLabel('Show less'));
  const read = p.articles()[0].find((n) => n.textContent === 'Mark read' && n.tag === 'button');
  read.focus();
  read.on.click();
  await settle();
  assert.equal(p.document.activeElement, p.articles()[0], 'its only button is gone, so the announcement itself');
});

test('the next user of the tab does not see the list of the one before', async () => {
  const p = await page({ items: [item({ title: 'For the first user' })], status: { syncing: true } });
  p.window.AnnouncementsPage.clearSessionState();
  assert.ok(!p.view.textContent.includes('For the first user'));
  const before = p.calls.length;
  p.fire();
  await settle();
  assert.equal(p.calls.length, before, 'no request runs on behind the sign-in form');
  p.server.fail = 'offline';
  await p.window.loadAnnouncementsPage();
  assert.ok(!p.view.textContent.includes('unread'));
  assert.match(fs.readFileSync(path.join(ui, 'pages/dashboard-bootstrap.js'), 'utf8'), /AnnouncementsPage\.clearSessionState\(\)/);
});

test('a slow first load says that it is loading', async () => {
  const p = await page({ hang: true });
  assert.ok(p.view.textContent.includes('Loading'));
});

test('a failed load says why', async () => {
  const p = await page();
  p.server.fail = 'database is down';
  await p.window.loadAnnouncementsPage();
  assert.ok(p.view.textContent.includes('database is down'));
});

test('the page is wired into the menu, the router and the server paths', () => {
  const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
  const html = read('index.html');
  const assets = html.slice(html.indexOf('id="assets-subnav"'), html.indexOf('id="nav-cve-radar"'));
  assert.ok(assets.includes('id="nav-announcements"'), 'in Programs & Assets');
  assert.ok(html.includes('id="view-announcements"') && html.includes('/ui/pages/announcements.js'));
  assert.ok(read('pages/router-core.js').includes("announcements: '/announcements'"));
  assert.ok(read('pages/app-config-state.js').includes("'announcements'"));
  assert.ok(read('pages/polling.js').includes("case 'announcements'"));
  assert.match(fs.readFileSync(path.join(ui, '../api.go'), 'utf8'), /range \[\]string\{[^}]*"announcements"/);
});
