// The tab Announcements of Assets: other people's titles and bodies are only ever text,
// and the filters, read marks and the sync talk to the API.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { page: open, read } = require('./assets-page.js');

const src = read('pages/announcements.js');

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
  querySelector(sel) { return this.find((n) => sel.slice(1, -1) in n.attrs) || null; }
  get dataset() { return { key: this.attrs['data-key'] }; }
  matches(sel) { return sel.slice(1, -1) in this.attrs; }
  closest() { for (let n = this; n; n = n.parentNode) if (n.tag === 'article') return n; return null; }
  focus() { Node.document.activeElement = this; }
}

const settle = () => new Promise((r) => setTimeout(r, 12));

// page opens the tab over a pretend server. view: what stands in the place of the table.
async function page({ items = [], status = {}, programs = [], failStatus = false, at = '/assets?tab=announcements', ...more } = {}) {
  const view = new Node('div');
  const toasts = [];
  const timers = []; // the long ones, run by hand
  const document = { activeElement: null, querySelector: (sel) => view.find((n) => n.tag === 'article' && sel.includes(`"${n.attrs['data-key']}"`)) || null };
  Node.document = document;
  const server = { failStatus, status: { accounts: [], last_sync: 1766361600, syncing: false, has_account: true, every_minutes: 30, ...status } };
  const p = await open({
    at, files: ['announcements.js'], ...more,
    api: {
      '/api/announcements/status': () => { if (server.fail || server.failStatus) throw new Error('down'); return server.status; },
      '/api/announcements?': () => {
        if (server.fail) throw new Error(server.fail);
        return { items, total: server.total || items.length, unread: items.filter((i) => !i.read).length, programs, newest: 7 };
      },
      'POST /api/announcements/read': () => { if (server.fail) throw new Error(server.fail); return { unread: 0 }; },
      'POST /api/announcements/sync': () => { if (server.fail) throw new Error(server.fail); return { started: true }; },
    },
    setup: (q, ctx) => {
      const wait = ctx.setTimeout;
      Object.assign(ctx, { setTimeout: (fn, ms) => (ms < 4000 ? wait(fn, ms) : timers.push(fn)), clearTimeout: (id) => { if (typeof id === 'number') delete timers[id - 1]; else clearTimeout(id); } });
      Object.assign(ctx.document, { createElement: (tag) => new Node(tag), createTextNode: (t) => new Node('#text', t), querySelector: document.querySelector });
      Object.defineProperty(ctx.document, 'activeElement', { get: () => document.activeElement });
      q.window.timeAgo = () => '5m ago';
      q.window.showToast = (...a) => toasts.push(a);
      q.part('as-table').replaceChildren = (...nodes) => view.replaceChildren(...nodes);
    },
  });
  await settle();
  return {
    ...p, view, server, toasts, document, note: () => p.part('as-note').textContent,
    fire: () => timers.splice(0, timers.length, ...timers.map(() => undefined)).forEach((fn) => fn && fn()),
    byLabel: (label) => view.find((n) => n.tag === 'button' && n.textContent === label),
    articles: () => view.all((n) => n.tag === 'article'),
    asked: () => new URLSearchParams(p.calls.filter((c) => c.startsWith('/api/announcements?')).at(-1).split('?')[1]),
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
  assert.equal(p.calls.at(-1), 'POST /api/announcements/read {"ids":[1]}');
  assert.ok(!p.articles()[0].className.includes('unread'));

  const q = await page({ items: [item()] });
  assert.deepEqual([q.menu(), q.note()], [['Mark all read', 'Sync now', 'Assets of the hunts'], '1 unread. Last sync 5m ago.']);
  await q.act('read');
  assert.equal(q.calls.at(-1), 'POST /api/announcements/read {"all":true,"up_to":7}');
  assert.deepEqual([q.menu(), q.note()], [['Sync now', 'Assets of the hunts'], '0 unread. Last sync 5m ago.']);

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
  assert.equal(p.calls.at(-1), 'POST /api/announcements/read {"ids":[1]}');
  assert.ok(p.byLabel('Show less'));
});

test('search, program, unread and paging reach the API', async () => {
  const p = await page({ items: [item()], programs: [{ platform: 'bc', program: 'acme', name: 'Acme', count: 1 }] });
  p.server.total = 120;
  p.type(' a&b ');
  await p.key('Enter');
  assert.equal(p.asked().get('q'), 'a&b');
  assert.equal(p.text('as-filter-menu'), 'Program All programs Acme (1) Show Unread only');
  await p.set('program', 'bc/acme');
  assert.deepEqual([p.asked().get('platform'), p.asked().get('program')], ['bc', 'acme']);
  await p.turn('as-next');
  assert.equal(p.asked().get('offset'), '50');
  await p.set('unread', '1', true);
  assert.deepEqual([p.asked().get('unread'), p.asked().get('offset')], ['1', '0'], 'a new filter starts at the first page');
  assert.equal(p.url(), '/assets?tab=announcements&program=bc%2Facme&unread=1&q=a%26b');
  await p.set('platform', 'h1');
  assert.deepEqual([p.asked().get('platform'), p.asked().get('program')], ['h1', null], 'a program of one platform is not one of another');
});

test('reading some of the unread ones does not make the next page skip others', async () => {
  const p = await page({ items: Array.from({ length: 50 }, (_, i) => item({ id: i + 1 })), at: '/assets?tab=announcements&unread=1' });
  p.server.total = 120;
  await p.act('refresh');
  for (let i = 0; i < 3; i++) { p.byLabel('Mark read').on.click(); await settle(); }
  p.server.total = 117;
  await p.turn('as-next');
  assert.equal(p.asked().get('offset'), '47', 'three left the unread list, so the next one is at 47');
  assert.equal(p.part('as-range').textContent, '51–100 / 120');
});

test('the sync, when it was last and what went wrong with an account', async () => {
  const p = await page({ items: [item()], status: { accounts: [
    { platform: 'bc', account: 'main', source: 'api', error: 'this API token was revoked' },
    { platform: 'bc', account: 'second', source: 'session', next_at: Date.now() / 1000 + 900 }] } });
  assert.ok(p.view.textContent.includes('Bugcrowd main: this API token was revoked'));
  assert.ok(p.view.textContent.includes('Bugcrowd second has no API token'));
  p.server.status = { ...p.server.status, syncing: true, accounts: [{ platform: 'bc', account: 'main', source: 'api', due: 500, checked: 12 }] };
  p.menu();
  await p.act('sync');
  assert.ok(p.calls.includes('POST /api/announcements/sync {}'));
  assert.deepEqual([p.note(), p.menu()], ['1 unread. Reading the platforms now.', ['Mark all read', 'Assets of the hunts']], 'no second one while it runs');
  assert.ok(p.view.textContent.includes('read 12 of 500 programs'));
  const none = await page({ items: [item()], status: { has_account: false } });
  assert.ok(none.view.textContent.includes('No Bugcrowd account is saved'));
  assert.deepEqual(none.menu(), ['Mark all read', 'Assets of the hunts']);
  assert.match((await page({ status: { has_account: false } })).text(), /^No announcements yet They come from a Bugcrowd account, which an admin adds in Settings\.$/);
});

test('a lost connection during a sync does not end the asking', async () => {
  const p = await page({ items: [item()], status: { syncing: true } });
  p.server.fail = 'Failed to fetch';
  p.fire();
  await settle();
  assert.ok(p.view.textContent.includes('Could not read the sync status'));
  p.server.fail = '';
  p.server.status = { ...p.server.status, syncing: false };
  p.fire();
  await settle();
  await settle();
  assert.ok(p.menu().includes('Sync now'), 'the page asked again once the server was back');
});

test('a status that never came is said and asked for again', async () => {
  const p = await page({ items: [item()], failStatus: true });
  assert.ok(p.view.textContent.includes('Could not read the sync status'));
  p.server.failStatus = false;
  p.fire();
  await settle();
  assert.match(p.note(), /Last sync 5m ago/);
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
  p.window.AssetsPage.clearSessionState();
  assert.equal(p.html(), '');
  const before = p.calls.length;
  p.fire();
  await settle();
  assert.equal(p.calls.length, before, 'no request runs on behind the sign-in form');
  p.server.fail = 'offline';
  await p.window.loadAssetsPage();
  assert.equal(p.note(), '');
  assert.match(read('pages/dashboard-bootstrap.js'), /AnnouncementsPage\.clearSessionState\(\)/);
});

test('a failed load says why, and the old address leads here', async () => {
  const p = await page({ at: '/announcements', items: [item()] });
  assert.equal(p.url(), '/assets?tab=announcements');
  p.server.fail = 'database is down';
  await p.act('refresh');
  assert.match(p.text(), /could not be loaded: database is down\. Try again/);
});
