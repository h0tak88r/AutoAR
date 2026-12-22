// The hunt engine inside the dashboard: which menu shows, how the frame and the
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

// The real menu entries, read out of index.html.
function menuItems() {
  return Array.from(html.matchAll(/<div class="nav-subitem"([^>]*data-hunt-path="([^"]+)"[^>]*)>/g), (m) => {
    const el = element({ huntPath: m[2], label: /data-label="([^"]+)"/.exec(m[1])[1] });
    el.admin = m[1].includes('data-hunt-admin');
    return el;
  });
}

function harness({ url = '/ui', role = 'admin', status = { enabled: true, reachable: true, pending_approvals: 0, old_runs: 0 } } = {}) {
  const els = {};
  for (const id of ['nav-hunt-section', 'nav-huntruns-ext', 'nav-hunt-old', 'nav-group-hunt', 'hunt-approvals-badge',
    'hunt-head-badge', 'hunt-state', 'hunt-models', 'view-hunt-engine', 'topbar-title']) els[id] = element();
  const menu = menuItems();
  const timers = new Map();
  let timerId = 0;
  const h = { els, menu, status, pushes: [], replaced: [], posts: [], loads: [], frame: null, statusCalls: 0 };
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
    };
    f.contentDocument = { title: 'ARTEX', querySelector: () => null };
    f.remove = () => { h.frame = null; };
    h.frame = f;
    return f;
  };
  els['view-hunt-engine'].appendChild = () => {};
  const store = {};
  const document = {
    title: 'AutoAR Dashboard', hidden: false, documentElement: element(),
    getElementById: (id) => els[id] || null,
    querySelectorAll: (sel) => (sel.includes('data-hunt-admin') ? menu.filter((el) => el.admin) : menu),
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
    window, document, location: loc, history, URL, console,
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
    setTimeout: (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId; },
    clearTimeout: (id) => timers.delete(id),
    setInterval: () => 1, clearInterval: () => {},
  };
  vm.runInNewContext(src, ctx);
  vm.runInNewContext(routerCore, ctx);
  Object.assign(h, {
    window, document, loc, store, setURL, page: window.HuntEnginePage,
    fire: (ms) => { for (const [id, t] of timers) if (t.ms === ms) { timers.delete(id); t.fn(); } },
    loaded: () => h.frame.listeners.load.forEach((fn) => fn()),
    message: (data, over = {}) => h.onmessage({ origin: ORIGIN, source: h.frame && h.frame.contentWindow, data, ...over }),
    route: (p, title) => h.message({ type: 'autoar-hunt:route', path: p, title }),
    item: (label) => menu.find((el) => el.dataset.label === label),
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

test('the Hunt group replaces Hunt Runs only while an engine is set up', async () => {
  const on = harness({ status: { enabled: true, reachable: false, pending_approvals: 3, old_runs: 2 } });
  on.page.init();
  await flush();
  assert.equal(on.els['nav-hunt-section'].style.display, '');
  assert.equal(on.els['nav-huntruns-ext'].style.display, 'none');
  assert.equal(on.els['nav-hunt-old'].style.display, '');
  assert.equal(on.els['hunt-approvals-badge'].textContent, '3');
  assert.equal(on.els['hunt-head-badge'].hidden, false);

  const missing = Object.assign(new Error('not found'), { status: 404 });
  for (const status of [{ enabled: false, old_runs: 5 }, missing]) {
    const off = harness({ status });
    off.page.init();
    await flush();
    assert.equal(off.els['nav-hunt-section'].style.display, 'none');
    assert.equal(off.els['nav-huntruns-ext'].style.display, '');
    assert.equal(off.els['nav-hunt-old'].style.display, 'none');
    assert.equal(off.els['hunt-approvals-badge'].hidden, true);
  }
});

test('the page says when no AI model answers, until one does', async () => {
  const why = 'No AI model answers, so the hunts wait. DeepSeek has no credit left.';
  const h = await opened({ status: { enabled: true, reachable: true, models: why } });
  assert.equal(h.els['hunt-models'].textContent, why);
  assert.equal(h.els['hunt-models'].hidden, false);
  assert.ok(h.frame, 'the hunts stay on the page');
  h.status.models = '';
  await h.page.loadStatus();
  assert.equal(h.els['hunt-models'].hidden, true);
  assert.match(html, /<div class="hunt-models" id="hunt-models" role="status" hidden><\/div>/);
});

test('a failed status check keeps the menu as it was', async () => {
  const h = harness();
  h.page.init();
  await flush();
  h.status = new Error('offline');
  assert.equal(await h.page.loadStatus(), null);
  assert.equal(h.els['nav-hunt-section'].style.display, '');
});

test('members get every entry but the engine settings', async () => {
  const shown = async (role) => {
    const h = harness({ role });
    h.page.init();
    await flush();
    return h.menu.filter((el) => el.style.display !== 'none').map((el) => el.dataset.label);
  };
  const everyone = ['Hunts', 'Hunt findings', 'Traffic', 'Assets', 'Chat', 'Approvals'];
  assert.deepEqual(await shown('member'), everyone);
  assert.deepEqual(await shown('admin'), [...everyone, 'Models', 'Tools (MCP)', 'Skills', 'Agents', 'Engine settings']);
});

test('a pinned Hunt Runs entry leaves with the original, for members too', async () => {
  for (const role of ['admin', 'member']) {
    const h = harness({ role });
    const seen = [];
    h.window.SidebarCustomize = { renderPinned: () => seen.push(h.els['nav-huntruns-ext'].style.display) };
    h.page.init();
    await flush();
    assert.equal(seen.at(-1), 'none', role);
  }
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

test('/hunts alone opens the hunts list', async () => {
  const h = await opened({ url: '/hunts' });
  assert.equal(h.address(), '/hunts/function/tasks/');
});

test('the address, title and menu follow the frame without new history entries', async () => {
  const h = await opened();
  h.route('/function/findings/?q=1', 'Findings');
  assert.equal(h.address(), '/hunts/function/findings/?q=1');
  assert.equal(h.pushes.length, 0);
  assert.equal(h.els['topbar-title'].textContent, 'Hunt findings', 'a page of the menu has the name the menu gives it');
  assert.equal(h.document.title, 'Hunt findings - AutoAR');
  assert.equal(h.item('Hunt findings').classList.contains('active'), true);
  assert.equal(h.item('Hunts').classList.contains('active'), false);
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
  assert.doesNotMatch(h.els['hunt-state'].innerHTML, /No hunt engine is configured/);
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
  assert.equal(h.els['nav-hunt-section'].style.display, 'none');
});

test('the router knows /hunts and everything below it', () => {
  const h = harness();
  assert.equal(h.window.viewForPath('/hunts'), 'hunt-engine');
  assert.equal(h.window.viewForPath('/hunts/function/tasks/detail/'), 'hunt-engine');
  assert.equal(h.window.viewForPath('/huntsman'), null);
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
