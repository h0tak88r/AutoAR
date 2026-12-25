// Hunt inside the dashboard: what the menu shows, how the frame and the
// address bar stay in step, and what the page refuses from the frame.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const read = (p) => fs.readFileSync(path.join(root, 'internal/api/ui', p), 'utf8');
const html = read('index.html');
const src = read('pages/hunt-engine.js');
const routerCore = read('pages/router-core.js');
const ORIGIN = 'https://autoar.test';
const flush = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };

function element(dataset = {}) {
  const classes = new Set();
  const listeners = {};
  const attrs = {};
  return {
    dataset, style: {}, hidden: false, textContent: '', title: '', innerHTML: '', attrs, listeners,
    classList: {
      add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c),
      toggle: (c, on) => { if (on) classes.add(c); else classes.delete(c); return on; },
    },
    setAttribute: (k, v) => { attrs[k] = v; }, getAttribute: (k) => attrs[k] ?? null, removeAttribute: (k) => { delete attrs[k]; },
    addEventListener: (t, fn) => { (listeners[t] ||= []).push(fn); },
    click() { (listeners.click || []).forEach((fn) => fn({})); },
    querySelector: () => null,
  };
}

// The real menu, read out of index.html: each group with its entries.
function menuGroups() {
  const nav = html.slice(html.indexOf('id="hunt-subnav"'), html.indexOf('id="nav-monitor"'));
  return nav.split('<div class="nav-group-head nav-subhead').slice(1).map((part) => {
    const head = element();
    head.admin = part.slice(0, part.indexOf('>')).includes('data-hunt-admin');
    if (part.startsWith(' expanded')) head.classList.add('expanded');
    const label = /role="menu" aria-label="([^"]+)"/.exec(part)[1].replace('&amp;', '&');
    const list = { previousElementSibling: head, getAttribute: () => label };
    const items = Array.from(part.matchAll(/<div class="nav-subitem"([^>]*data-hunt-path="([^"]+)"[^>]*)>([^<]+)/g), (m) => {
      const el = element({ huntPath: m[2], label: /data-label="([^"]+)"/.exec(m[1])[1] });
      assert.equal(m[3], el.dataset.label);
      el.admin = m[1].includes('data-hunt-admin');
      if (el.admin) el.dataset.huntAdmin = '';
      el.parentElement = list;
      return el;
    });
    return { label, head, items };
  });
}

function harness({ url = '/ui', role = 'admin', status = { enabled: true, reachable: true, pending_approvals: 0 } } = {}) {
  const els = {};
  for (const id of ['nav-group-hunt', 'hunt-approvals-badge', 'hunt-guardrails-badge', 'hunt-head-badge',
    'hunt-state', 'hunt-models', 'view-hunt-engine', 'topbar-title']) els[id] = element();
  const groups = menuGroups();
  const menu = groups.flatMap((g) => g.items);
  // An entry of a folded group has no place to scroll to.
  const unfolded = (el) => [els['nav-group-hunt'], el.parentElement.previousElementSibling].every((head) => head.classList.contains('expanded'));
  menu.forEach((el) => { el.scrollIntoView = () => { if (unfolded(el)) h.inSight.push(el.dataset.label); }; });
  const timers = new Map();
  let timerId = 0;
  const h = { els, menu, groups, status, pushes: [], replaced: [], posts: [], loads: [], inSight: [], frame: null, statusCalls: 0 };
  const loc = { origin: ORIGIN };
  const setURL = (u) => { const x = new URL(u, ORIGIN); Object.assign(loc, { href: x.href, pathname: x.pathname, search: x.search, hash: x.hash }); };
  setURL(url);
  const history = {
    pushState: (_s, _t, u) => { h.pushes.push(u); setURL(u); },
    replaceState: (_s, _t, u) => { h.replaced.push(u); setURL(u); },
  };
  const makeFrame = () => {
    const f = element();
    f.contentWindow = {
      location: { href: 'about:blank', replace: (u) => { h.loads.push(u); const x = new URL(u, ORIGIN); f.contentWindow.location = { ...f.contentWindow.location, href: x.href, pathname: x.pathname, search: x.search, hash: x.hash, replace: f.contentWindow.location.replace }; } },
      postMessage: (data, origin) => h.posts.push({ ...data, origin }),
      listeners: {},
      addEventListener: (t, fn) => { f.contentWindow.listeners[t] = fn; },
    };
    f.contentDocument = { title: 'ARTEX', querySelector: () => null };
    f.remove = () => { h.frame = null; };
    h.frame = f;
    return f;
  };
  els['view-hunt-engine'].appendChild = () => {};
  const document = {
    title: 'AutoAR Dashboard', hidden: false, documentElement: element(),
    getElementById: (id) => els[id] || null,
    querySelectorAll: (sel) => (sel.includes('data-hunt-admin') ? [...groups.map((g) => g.head), ...menu].filter((el) => el.admin) : menu),
    createElement: makeFrame,
  };
  const window = {
    state: { view: 'overview', _me: { role } },
    location: loc,
    esc: (v) => String(v).replace(/</g, '&lt;'),
    addEventListener: (t, fn) => { h[`on${t}`] = fn; },
    apiFetch: async () => { h.statusCalls++; if (h.status instanceof Error) throw h.status; return h.status; },
    navigateTo: (view) => { window.state.view = view; window.HuntEnginePage.show(); },
  };
  const ctx = {
    window, document, location: loc, history, URL, console, MouseEvent: class { constructor(type, init) { Object.assign(this, { type }, init); } },
    setTimeout: (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId; },
    clearTimeout: (id) => timers.delete(id),
    setInterval: () => 1, clearInterval: () => {},
  };
  vm.runInNewContext(src, ctx);
  vm.runInNewContext(routerCore, ctx);
  Object.assign(h, {
    window, document, loc, setURL, page: window.HuntEnginePage,
    fire: (ms) => { for (const [id, t] of timers) if (t.ms === ms) { timers.delete(id); t.fn(); } },
    loaded: () => h.frame.listeners.load.forEach((fn) => fn()),
    message: (data, over = {}) => h.onmessage({ origin: ORIGIN, source: h.frame && h.frame.contentWindow, data, ...over }),
    route: (p, title) => h.message({ type: 'autoar-hunt:route', path: p, title }),
    item: (label) => menu.find((el) => el.dataset.label === label),
    open: () => groups.filter((g) => g.head.classList.contains('expanded')).map((g) => g.label),
    address: () => loc.pathname + loc.search + loc.hash,
  });
  return h;
}

async function opened(opts = {}) {
  const h = harness({ url: '/hunts/function/tasks/', ...opts });
  h.page.init();
  h.window.navigateTo('hunt-engine');
  await flush();
  h.loaded();
  return h;
}

test('Hunt is always in the menu, with what waits for approval', async () => {
  assert.match(html, /<div class="nav-group" id="nav-hunt-section">/);
  const h = harness({ status: { enabled: true, reachable: false, pending_approvals: 3 } });
  h.page.init();
  await flush();
  for (const id of ['hunt-approvals-badge', 'hunt-guardrails-badge', 'hunt-head-badge']) {
    assert.equal(h.els[id].textContent, '3', id);
    assert.equal(h.els[id].hidden, false, id);
  }
  h.status = new Error('offline');
  assert.equal(await h.page.loadStatus(), null);
  assert.equal(h.els['hunt-head-badge'].hidden, false, 'a failed status check changes nothing');
});

test('without an engine the page says how to set Hunt up, and opens once it is', async () => {
  const guide = fs.readFileSync(path.join(root, 'docs/HUNT_ENGINE.md'), 'utf8');
  for (const role of ['admin', 'member']) {
    const h = harness({ url: '/ui/hunt/?run=run_1', role, status: { enabled: false } });
    h.page.init();
    h.window.navigateTo('hunt-engine');
    await flush();
    const text = h.els['hunt-state'].innerHTML;
    assert.match(text, /Hunt is not set up/);
    const names = Array.from(text.matchAll(/<code>([^<]+)<\/code>/g), (m) => m[1]);
    assert.equal(names.length, 5);
    names.forEach((n) => assert.ok(guide.includes(n), `the guide does not know ${n}`));
    assert.equal(h.address(), '/hunts/function/tasks/');
    assert.equal(h.loads.length, 0);
    h.status = { enabled: true, reachable: true };
    await h.page.loadStatus();
    assert.deepEqual(h.loads, ['/hunt/function/tasks/']);
  }
});

test('the page says when no AI model answers, until one does', async () => {
  const why = 'No AI model answers, so the hunts wait.';
  const h = await opened({ status: { enabled: true, reachable: true, models: why } });
  assert.equal(h.els['hunt-models'].textContent, why);
  assert.equal(h.els['hunt-models'].hidden, false);
  assert.ok(h.frame, 'the hunts stay on the page');
  h.status.models = '';
  await h.page.loadStatus();
  assert.equal(h.els['hunt-models'].hidden, true);
  assert.match(html, /<div class="hunt-models" id="hunt-models" role="status" hidden><\/div>/);
});

test("the menu has every page of ARTEX, in ARTEX's groups and order", () => {
  const artex = fs.readFileSync(path.join(root, 'artex/web/src/navigation/sidebar/sidebar-items.ts'), 'utf8');
  const theirs = artex.slice(artex.indexOf('export const sidebarItems')).split('label: t("').slice(1).map((part) => [
    part.slice(0, part.indexOf('"')),
    // AutoAR has pages called Findings and Assets.
    ...Array.from(part.matchAll(/title: t\("([^"]+)"\), url: "([^"]+)"/g), (m) => `${['Findings', 'Assets'].includes(m[1]) ? `Hunt ${m[1].toLowerCase()}` : m[1]} ${m[2]}/`),
  ]);
  const ours = menuGroups().map((g) => [g.label, ...g.items.map((el) => `${el.dataset.label} ${el.dataset.huntPath}`)]);
  assert.deepEqual(ours, theirs);
  assert.equal(ours.flat().length, 6 + 23);
});

test('members get every page but the ones with settings and secrets', async () => {
  const hidden = async (role) => {
    const h = harness({ role });
    h.page.init();
    await flush();
    const off = (el) => el.style.display === 'none';
    assert.deepEqual([...h.page.pages()].map((p) => p.title), h.menu.filter((el) => !off(el)).map((el) => el.dataset.label), 'the search finds what the menu shows');
    return [...h.menu.filter(off).map((el) => el.dataset.label), ...h.groups.filter((g) => off(g.head)).map((g) => g.label)];
  };
  assert.deepEqual(await hidden('admin'), []);
  assert.deepEqual(await hidden('member'), ['LLM', 'MCP', 'Notifications', 'Chat bot', 'Logs', 'System Settings', 'Administration']);
});

test('a group unfolds for its page, and the longest path names the entry', async () => {
  const h = await opened();
  assert.deepEqual(h.open(), ['Overview', 'Engagements']);
  for (const [p, label] of [['/system/intercept/rules/', 'Interception Rules'], ['/system/intercept/assets/', 'Asset Interception'],
    ['/system/intercept/approvals/', 'Approval Records'], ['/system/intercept/', 'Approval Records']]) {
    h.route(p, 'x');
    assert.deepEqual(h.menu.filter((el) => el.classList.contains('active')).map((el) => el.dataset.label), [label], p);
  }
  assert.deepEqual(h.open(), ['Overview', 'Engagements', 'Guardrails']);
  // Folded by hand, it stays so while the page is the same.
  const guardrails = h.groups.find((g) => g.label === 'Guardrails').head;
  guardrails.classList.remove('expanded');
  h.route('/system/intercept/?page=2', 'x');
  assert.equal(guardrails.classList.contains('expanded'), false);
  h.item('LLM Recording').click();
  assert.deepEqual(h.open(), ['Overview', 'Engagements', 'Evidence']);
});

test('the entry of a page that opens is scrolled into sight, once its group is open', async () => {
  const h = await opened({ url: '/hunts/system/settings/' });
  h.fire(300);
  assert.deepEqual(h.inSight, ['System Settings']);
  h.route('/system/settings/?tab=2', 'x');
  h.fire(300);
  assert.deepEqual(h.inSight, ['System Settings'], 'a person may scroll the menu away from it');
  h.route('/function/tasks/detail/?id=3', 'x');
  h.fire(300);
  assert.deepEqual(h.inSight, ['System Settings', 'Hunts']);
});

test('a shared link opens that engine page', async () => {
  const h = await opened({ url: '/hunts/function/tasks/detail/?id=3' });
  assert.deepEqual(h.loads, ['/hunt/function/tasks/detail/?id=3']);
  assert.equal(h.address(), '/hunts/function/tasks/detail/?id=3');
  assert.equal(h.els['hunt-state'].hidden, true);
  assert.equal(h.item('Hunts').classList.contains('active'), true);
  assert.equal(h.pushes.length, 0);
  assert.equal(h.frame.attrs.allow.includes('clipboard-write'), true);
  assert.equal('sandbox' in h.frame.attrs, false, 'a sandbox would block the shared login and downloads');
});

// As the engine writes them into notifications and the answers of its chat bot.
test('links in messages open their page', async () => {
  for (const [link, item] of [['/function/tasks/detail?id=3', 'Hunts'], ['/function/findings/detail?id=5', 'Hunt findings'],
    ['/system/intercept/approvals', 'Approval Records']]) {
    const h = await opened({ url: `/hunts${link}` });
    assert.deepEqual(h.loads, [`/hunt${link}`]);
    assert.equal(h.address(), `/hunts${link}`);
    assert.equal(h.item(item).classList.contains('active'), true, link);
  }
});

test('/hunts alone and old links open the hunts list', async () => {
  for (const url of ['/hunts', '/hunts/', '/hunt-runs', '/ui/hunt/?run=run_1', '/leaked-keys?id=2']) {
    const h = await opened({ url });
    assert.equal(h.address(), '/hunts/function/tasks/', url);
    assert.equal(h.pushes.length, 0, 'the old address does not stay in the history');
  }
});

test('the address, title and menu follow the frame without new history entries', async () => {
  const h = await opened();
  h.route('/function/findings/?q=1', 'Findings');
  assert.equal(h.address(), '/hunts/function/findings/?q=1');
  assert.equal(h.pushes.length, 0);
  assert.equal(h.els['topbar-title'].textContent, 'Hunt findings');
  assert.equal(h.document.title, 'Hunt findings - AutoAR');
  assert.equal(h.item('Hunt findings').classList.contains('active'), true);
  assert.equal(h.item('Hunts').classList.contains('active'), false);
});

test('every page of the menu is called what the menu calls it', async () => {
  const h = await opened();
  const title = () => [h.els['topbar-title'].textContent, h.document.title];
  for (const el of h.menu) {
    const name = [el.dataset.label, `${el.dataset.label} - AutoAR`];
    el.click();
    assert.deepEqual(title(), name, 'before the page is there');
    h.route(`${el.dataset.huntPath}?page=2`, "ARTEX's name");
    assert.deepEqual(title(), name);
  }
  h.route('/function/findings/detail/?id=45', 'Finding #45');
  assert.deepEqual(title(), ['Finding #45', 'Finding #45 - AutoAR']);
});

test('a menu click moves the loaded frame instead of reloading it', async () => {
  const h = await opened();
  h.item('Chat').click();
  const nav = h.posts.at(-1);
  assert.deepEqual([nav.type, nav.path, nav.origin], ['autoar-hunt:navigate', '/chat/', ORIGIN]);
  assert.equal(h.loads.length, 1);
  assert.deepEqual(h.pushes, ['/hunts/chat/'], 'the engine adds no history entry for it');
  h.route('/chat', 'Chat');
  h.fire(4000);
  assert.equal(h.loads.length, 1);
});

test('a frame that ignores the message is loaded instead', async () => {
  const h = await opened();
  h.item('Chat').click();
  h.fire(4000);
  assert.deepEqual(h.loads.at(-1), '/hunt/chat/');
});

test('arriving from another view adds one entry, and back restores the page', async () => {
  const h = await opened();
  h.window.state.view = 'scans';
  h.page.leave();
  h.setURL('/scans');
  assert.equal(h.document.title, 'AutoAR Dashboard');
  assert.equal(h.menu.some((el) => el.classList.contains('active')), false);
  h.route('/function/tasks/detail/?id=9', 'x'); // a hidden frame never moves the address
  assert.equal(h.address(), '/scans');
  h.item('Traffic').click();
  assert.deepEqual(h.pushes, ['/hunts/function/traffic/']);
  assert.equal(h.posts.at(-1).path, '/function/traffic/');
  h.route('/function/traffic/', 'Traffic');
  // Back to an older entry whose address differs from the frame.
  h.setURL('/hunts/chat/');
  h.window.navigateTo('hunt-engine', { noHistory: true });
  assert.equal(h.posts.at(-1).path, '/chat/');
  assert.equal(h.pushes.length, 1);
});

test("keys and clicks in the frame reach AutoAR's search and menus", async () => {
  const h = await opened();
  const on = h.frame.contentWindow.listeners;
  let searches = 0;
  h.window.globalSearchOpen = () => { searches++; };
  const clicks = [];
  h.frame.dispatchEvent = (e) => clicks.push(e);
  const press = (key, over = {}) => {
    const e = { key, ctrlKey: true, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...over };
    on.keydown(e);
    return e;
  };
  assert.equal(press('k').defaultPrevented, true);
  assert.equal(searches, 1);
  press('k', { ctrlKey: false });
  press('j');
  press('k', { defaultPrevented: true }); // the live browser took it
  assert.equal(searches, 1);
  on.click();
  assert.deepEqual(clicks.map((e) => [e.type, e.bubbles]), [['click', true]]);
});

test('messages from elsewhere and paths outside the engine are ignored', async () => {
  const h = await opened();
  const before = h.address();
  const msg = { type: 'autoar-hunt:route', path: '/chat/', title: 'x' };
  h.message(msg, { origin: 'https://evil.example' });
  h.message(msg, { source: {} });
  h.message(null);
  for (const p of ['//evil.example/', 'https://evil.example/', '/\\evil.example', 'javascript:alert(1)', '/api/tasks', '/x/../api/tasks', '/.//evil.example', '', 7, undefined]) {
    h.route(p, 'x');
    assert.equal(h.page.safePath(p), '', String(p));
  }
  assert.equal(h.address(), before);
  assert.equal(h.page.safePath('/a/../../../ui/?x=1#y'), '/ui/?x=1#y', 'stays below /hunt');
});

test('a stopped engine shows the reason and opens by itself once it is back', async () => {
  const h = harness({ url: '/hunts/chat/', status: { enabled: true, reachable: false, error: 'Container <b> stopped.' } });
  h.page.init();
  h.window.navigateTo('hunt-engine');
  await flush();
  const panel = h.els['hunt-state'];
  assert.equal(panel.hidden, false);
  assert.match(panel.innerHTML, /not running/);
  assert.match(panel.innerHTML, /Container &lt;b> stopped\./);
  assert.match(panel.innerHTML, /data-hunt-retry/);
  assert.equal(h.loads.length, 0);
  h.status = { enabled: true, reachable: true };
  await h.page.loadStatus();
  await flush();
  assert.deepEqual(h.loads, ['/hunt/chat/']);
});

test('an engine that is set up wrongly is not called missing', async () => {
  const h = harness({ url: '/hunts/chat/', status: { enabled: false, reachable: false, error: "Check its URL and secret in AutoAR's environment." } });
  h.page.init();
  h.window.navigateTo('hunt-engine');
  await flush();
  assert.match(h.els['hunt-state'].innerHTML, /Check its URL and secret/);
  assert.doesNotMatch(h.els['hunt-state'].innerHTML, /<code>/, 'the steps are for a server without one');
});

test('a page that does not open is not titled after the one before it', async () => {
  const h = await opened();
  h.route('/function/findings/detail/?id=45', 'Finding #45');
  h.item('Chat').click();
  h.fire(4000);
  h.frame.contentDocument.querySelector = () => ({ getAttribute: () => 'The hunt engine is not answering.' });
  h.loaded();
  assert.equal(h.document.title, 'Chat - AutoAR');
  assert.equal(h.els['topbar-title'].textContent, 'Chat');
});

test('an AutoAR error page inside the frame becomes the error state', async () => {
  const h = harness({ url: '/hunts/chat/' });
  h.page.init();
  h.window.navigateTo('hunt-engine');
  await flush();
  h.frame.contentDocument.querySelector = () => ({ getAttribute: () => 'The hunt engine is not answering.' });
  h.loaded();
  assert.equal(h.frame, null);
  assert.match(h.els['hunt-state'].innerHTML, /not answering/);
});

test('signing out drops the frame, the badge and late answers', async () => {
  const h = await opened({ status: { enabled: true, reachable: true, pending_approvals: 4 } });
  const late = h.page.loadStatus();
  h.page.clearSessionState();
  assert.equal(await late, null);
  assert.equal(h.frame, null);
  assert.equal(h.els['hunt-approvals-badge'].hidden, true);
});

test('the router knows /hunts and everything below it', () => {
  const h = harness();
  assert.equal(h.window.viewForPath('/hunts'), 'hunt-engine');
  assert.equal(h.window.viewForPath('/hunts/function/tasks/detail/'), 'hunt-engine');
  assert.equal(h.window.viewForPath('/huntsman'), null);
  for (const old of ['/hunt-runs', '/ui/hunt', '/ui/hunt/', '/ui/graph/', '/leaked-keys']) assert.equal(h.window.viewForPath(old), 'hunt-engine', old);
  // Links in search results and notifications start with /ui.
  assert.equal(h.window.viewForPath('/ui/findings'), 'findings');
  assert.equal(h.window.viewForPath('/ui/cve-radar/'), 'cve-radar');
  assert.equal(h.window.viewForPath('/ui/'), 'overview');
  assert.equal(h.window.viewForPath('/uifindings'), null);
  assert.equal(h.window.pathForView('hunt-engine'), '/hunts/function/tasks/');
});

test('the source offer is in the sidebar and on the sign-in screen', () => {
  const link = /<a class="source-link" href="https:\/\/github\.com\/h0tak88r\/AutoAR" target="_blank" rel="noopener noreferrer"[^>]*>.*?Source code \(AGPL-3\.0\).*?<\/a>/;
  assert.match(html.slice(html.indexOf('id="auth-gate"'), html.indexOf('id="app-shell"')), link);
  assert.match(html.slice(html.indexOf('id="app-sidebar"'), html.indexOf('</aside>')), link);
});
