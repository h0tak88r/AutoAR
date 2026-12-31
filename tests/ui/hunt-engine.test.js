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
    querySelector: () => null, querySelectorAll: () => [], contains: () => false,
  };
}

// The real menu, read out of index.html.
function menuItems() {
  const nav = html.slice(html.indexOf('id="hunt-subnav"'), html.indexOf('id="nav-test-accounts"'));
  return Array.from(nav.matchAll(/<div class="nav-subitem" data-hunt-path="([^"]+)" data-label="([^"]+)" role="menuitem">([^<]+)/g), ([, huntPath, label, text]) => {
    assert.equal(text, label);
    return element({ huntPath, label });
  });
}

function harness({ url = '/ui', role = 'admin', status = { enabled: true, reachable: true, pending_approvals: 0 } } = {}) {
  const els = {};
  const own = ['overview', 'ai-agent', 'findings', 'assets', 'settings', 'quick-hunts'].map((view) => `nav-${view}`);
  for (const id of ['nav-group-hunt', 'hunt-approvals-badge', 'quick-hunts-badge', 'hunt-head-badge', 'hunt-tabs', 'hunt-body', 'hunt-state', 'hunt-models',
    'stat-card-hunts', 'stat-hunts', 'stat-hunts-footer', 'topbar-title', ...own]) {
    assert.ok(html.includes(`id="${id}"`), id);
    els[id] = element({ label: id });
  }
  const menu = menuItems();
  // An entry of the folded group has no place to scroll to.
  menu.forEach((el) => { el.scrollIntoView = () => { if (els['nav-group-hunt'].classList.contains('expanded')) h.inSight.push(el.dataset.label); }; });
  own.forEach((id) => { els[id].scrollIntoView = () => h.inSight.push(id); });
  const timers = new Map();
  let timerId = 0;
  const h = { els, menu, status, pushes: [], replaced: [], posts: [], loads: [], inSight: [], frame: null, statusCalls: 0 };
  const loc = { origin: ORIGIN };
  const setURL = (u) => { const x = new URL(u, ORIGIN); Object.assign(loc, { href: x.href, pathname: x.pathname, search: x.search, hash: x.hash }); };
  setURL(url);
  const history = {
    pushState: (_s, _t, u) => { h.pushes.push(u); setURL(u); },
    replaceState: (_s, _t, u) => { h.replaced.push(u); setURL(u); },
  };
  const links = () => Array.from(els['hunt-tabs'].innerHTML.matchAll(/<a class="eg-vtab( on)?" href="([^"]+)" (data-hunt-(?:link|back="([^"]+)"))( aria-current="page")?>(.*?)<\/a>/g), ([, on, href, , huntBack, now, text]) => {
    assert.equal(!!on, !!now);
    return { now: !!now, text: text.replace('<span aria-hidden="true">‹</span>', '‹'), dataset: { huntBack }, getAttribute: () => href };
  });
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
  els['hunt-body'].appendChild = () => {};
  const document = {
    title: 'AutoAR Dashboard', hidden: false, documentElement: element(),
    getElementById: (id) => els[id] || null,
    querySelectorAll: () => menu,
    addEventListener: (t, fn) => { h[`document ${t}`] = fn; },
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
    lit: () => [...menu, ...own.map((id) => els[id])].filter((el) => el.classList.contains('active') && el.attrs['aria-current'] === 'page').map((el) => el.dataset.label),
    // The tabs above the frame, the one of the page with a star.
    tabs: () => (els['hunt-tabs'].hidden ? [] : links().map((a) => (a.now ? '*' : '') + a.text)),
    // press clicks one of them, or a link of another page.
    press: (what, keys = {}) => {
      const a = typeof what === 'string' ? links().find((l) => l.text === what) : what;
      const e = { ...keys, target: { closest: () => a }, preventDefault() { this.defaultPrevented = true; } };
      h['document click'](e);
      return !!e.defaultPrevented;
    },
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
  for (const id of ['hunt-approvals-badge', 'hunt-head-badge']) {
    assert.equal(h.els[id].textContent, '3', id);
    assert.equal(h.els[id].hidden, false, id);
  }
  h.status = new Error('offline');
  assert.equal(await h.page.loadStatus(), null);
  assert.equal(h.els['hunt-head-badge'].hidden, false, 'a failed status check changes nothing');
});

test('the menu counts the quick hunts that wait for a decision', async () => {
  const h = harness({ status: { enabled: true, reachable: true, pending_approvals: 3, quick_waiting: 1 } });
  const badges = () => ['quick-hunts-badge', 'hunt-approvals-badge', 'hunt-head-badge'].map((id) => (h.els[id].hidden ? '' : `${h.els[id].textContent} ${h.els[id].title}`));
  h.page.quickWaiting(5);
  h.page.init();
  assert.deepEqual(badges(), ['', '', ''], 'nothing is known yet');
  await flush();
  assert.deepEqual(badges(), ['1 1 quick run waits for your decision', '3 3 waiting for approval', '4 3 waiting for approval, 1 quick run waits for your decision']);
  h.page.quickWaiting(120); // the page itself has read a newer count
  assert.deepEqual(badges(), ['99+ 120 quick runs wait for your decision', '3 3 waiting for approval', '99+ 3 waiting for approval, 120 quick runs wait for your decision']);
  h.page.quickWaiting(0);
  assert.deepEqual(badges(), ['', '3 3 waiting for approval', '3 3 waiting for approval']);
  h.status = { enabled: false, quick_waiting: 2 };
  await h.page.loadStatus();
  assert.deepEqual(badges(), ['', '', '']);
});

test('the Quick hunts page keeps the group open and its entry lit', async () => {
  const h = await opened();
  const group = h.els['nav-group-hunt'].classList;
  const state = () => [h.lit().join(), group.contains('has-active-child')];
  assert.deepEqual(state(), ['AutoAi runs', true]);
  group.remove('expanded');
  h.window.state.view = 'quick-hunts'; // as router-navigation.js opens it
  h.page.leave();
  assert.deepEqual([...state(), group.contains('expanded')], ['nav-quick-hunts', true, true]);
  h.window.state.view = 'overview';
  h.page.leave();
  assert.deepEqual(state(), ['', false]);
});

test('without an engine the page says how to set Hunt up, and opens once it is', async () => {
  const guide = fs.readFileSync(path.join(root, 'docs/HUNT_ENGINE.md'), 'utf8');
  for (const role of ['admin', 'member']) {
    const h = harness({ url: '/ui/hunt/?run=run_1', role, status: { enabled: false } });
    h.page.init();
    h.window.navigateTo('hunt-engine');
    await flush();
    const text = h.els['hunt-state'].innerHTML;
    assert.match(text, /AutoAi is not set up/);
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
  const why = 'No AI model answers, so the AutoAi runs wait.';
  const h = await opened({ status: { enabled: true, reachable: true, models: why } });
  assert.equal(h.els['hunt-models'].textContent, why);
  assert.equal(h.els['hunt-models'].hidden, false);
  assert.ok(h.frame, 'the AutoAi runs stay on the page');
  h.status.models = '';
  await h.page.loadStatus();
  assert.equal(h.els['hunt-models'].hidden, true);
  assert.match(html, /<div class="hunt-models" id="hunt-models" role="status" hidden><\/div>/);
});

test('the AutoAi menu has four entries for the engine, and every page of ARTEX has a place', () => {
  const h = harness();
  assert.deepEqual(h.menu.map((el) => `${el.dataset.label} ${el.dataset.huntPath}`), ['AutoAi runs /function/tasks/', 'Approvals /system/intercept/', 'Evidence /function/traffic/', 'Agents /system/agents/']);
  const artex = fs.readFileSync(path.join(root, 'artex/web/src/navigation/sidebar/sidebar-items.ts'), 'utf8');
  const theirs = Array.from(artex.slice(artex.indexOf('export const sidebarItems')).matchAll(/title: t\("([^"]+)"\), url: "([^"]+)"/g), ([, title, url]) => `${title} /hunts${url}/`);
  assert.equal(theirs.length, 23);
  // AutoAR has pages of these names, so that its search tells them apart.
  const NAMES = { 'AutoAi runs': 'AutoAi runs', 'AutoAi run results': 'Findings', 'AutoAi assets': 'Assets', 'AutoAi chat': 'Chat', 'AutoAi dashboard': 'Dashboard' };
  const ours = [...h.page.pages()].map((p) => `${NAMES[p.title] || p.title} ${p.url}`);
  // The import from another scanner is in no list; its address still opens it.
  assert.deepEqual([...ours, 'Asset Sync /hunts/function/sync/'].sort(), theirs.sort());
});

test('an area has its pages as tabs, and lights its entry of the menu', async () => {
  const h = await opened();
  assert.deepEqual([h.tabs(), h.lit()], [[], ['AutoAi runs']], 'one page needs no tabs');
  const at = (path) => { h.route(path, 'x'); return [h.lit().join(), ...h.tabs()].join(' | '); };
  const approvals = (n) => ['Approvals', 'Approval Records', 'Interception Rules', 'Asset Interception'].map((name, i) => (i === n ? `*${name}` : name)).join(' | ');
  assert.equal(at('/system/intercept/'), approvals(1));
  assert.equal(at('/system/intercept/approvals/?page=2'), approvals(1));
  assert.equal(at('/system/intercept/rules/'), approvals(2), 'the longest path names the page');
  assert.equal(at('/system/intercept/assets/'), approvals(3));
  assert.equal(at('/function/commands/'), 'Evidence | Traffic | Browser | *Tool Execution | LLM Recording | Workspace');
  assert.equal(at('/system/mcp/'), 'Agents | Agent | Skill | Tools | *MCP');
  // The pages that belong to one of AutoAR's own lead back to it.
  assert.equal(at('/dashboard/'), 'nav-overview | ‹ Overview | *AutoAi dashboard');
  assert.equal(at('/chat/'), 'nav-ai-agent | ‹ AutoAR Agent | *AutoAi chat');
  assert.equal(at('/function/findings/detail/?id=4'), 'nav-findings | ‹ Findings | *AutoAi run results');
  assert.equal(at('/function/assets/'), 'nav-assets | ‹ Assets | *AutoAi assets');
  assert.equal(at('/function/sync/'), 'nav-assets | ‹ Assets | AutoAi assets | *Asset Sync');
  assert.equal(at('/system/logs/'), 'nav-settings | ‹ Settings | LLM | Notifications | Chat bot | *Logs | System Settings');
  assert.equal(at('/function/tasks/detail/?id=3'), 'AutoAi runs');
  h.page.leave();
  assert.deepEqual(h.lit(), []);
});

test('a tab, a link on another page and the way back', async () => {
  const h = await opened({ url: '/hunts/system/intercept/' });
  assert.equal(h.press('Interception Rules'), true);
  assert.deepEqual([h.pushes, h.posts.at(-1).path, h.tabs()[1]], [['/hunts/system/intercept/rules/'], '/system/intercept/rules/', '*Interception Rules']);
  assert.equal(h.press('Asset Interception', { metaKey: true }), false, 'the browser opens a tab of its own');
  assert.equal(h.press(null), false);
  h.press({ dataset: {}, getAttribute: () => '/hunts/system/logs/' }); // as on Settings
  assert.equal(h.address(), '/hunts/system/logs/');
  const went = [];
  h.window.navigateTo = (view) => went.push(view);
  h.press('‹ Settings');
  assert.deepEqual([went, h.window.state._settingsTab], [['settings'], 'hunts']);
});

test('the tabs are written when they change, and the keyboard stays on the one it pressed', async () => {
  const h = await opened({ url: '/hunts/system/intercept/' });
  const strip = h.els['hunt-tabs'];
  let html = strip.innerHTML;
  let written = 0;
  Object.defineProperty(strip, 'innerHTML', { get: () => html, set: (v) => { html = v; written += 1; } });
  const focused = [];
  h.document.activeElement = { getAttribute: () => '/hunts/system/intercept/rules/' };
  strip.contains = (el) => el === h.document.activeElement;
  strip.querySelectorAll = () => Array.from(html.matchAll(/href="([^"]+)"/g), ([, href]) => ({ getAttribute: () => href, focus: () => focused.push(href) }));
  h.route('/system/intercept/?page=2', 'x');
  assert.deepEqual([written, focused], [0, []]);
  h.press('Interception Rules');
  h.route('/system/intercept/rules/', 'x');
  assert.deepEqual([written, focused], [1, ['/hunts/system/intercept/rules/']]);
});

test('members get every page but the MCP servers', async () => {
  const names = (role) => [...harness({ role }).page.pages()].map((p) => p.title);
  const members = names('member');
  assert.deepEqual(names('admin').filter((name) => !members.includes(name)), ['MCP']);
  const h = await opened({ role: 'member', url: '/hunts/system/agents/' });
  assert.deepEqual(h.tabs(), ['*Agent', 'Skill', 'Tools']);
});

test('the group unfolds for its pages only, and stays as a person folds it', async () => {
  const h = await opened();
  const head = h.els['nav-group-hunt'];
  const open = () => head.classList.contains('expanded');
  assert.equal(open(), true);
  assert.equal(head.classList.contains('has-active-child'), true);
  head.classList.remove('expanded');
  h.route('/function/tasks/?page=2', 'x');
  assert.equal(open(), false);
  h.page.open('/system/logs/');
  assert.deepEqual([open(), head.classList.contains('has-active-child')], [false, false], 'a page of Settings is not in it');
  h.item('Evidence').click();
  assert.equal(open(), true);
});

test('the entry of a page that opens is scrolled into sight, once the group is open', async () => {
  const h = await opened({ url: '/hunts/system/settings/' });
  h.fire(300);
  assert.deepEqual(h.inSight, ['nav-settings']);
  h.route('/system/settings/?tab=2', 'x');
  h.fire(300);
  assert.deepEqual(h.inSight, ['nav-settings'], 'a person may scroll the menu away from it');
  h.route('/function/tasks/detail/?id=3', 'x');
  h.fire(300);
  assert.deepEqual(h.inSight, ['nav-settings', 'AutoAi runs']);
});

test('the Overview counts the hunts, once there is an engine', async () => {
  const h = harness({ status: { enabled: true, reachable: true, running: 2, paused: 1, pending_approvals: 3 } });
  const card = () => [h.els['stat-card-hunts'].style.display, h.els['stat-hunts'].textContent, h.els['stat-hunts-footer'].innerHTML.replace(/<a [^>]*href="([^"]+)" data-hunt-link>(.*?)<\/a>/g, '[$2 $1]')];
  h.page.init();
  assert.equal(card()[0], 'none', 'not known yet');
  await flush();
  assert.deepEqual(card(), ['', 2, 'Paused: 1 · [3 waiting for approval /hunts/system/intercept/] · [AutoAi dashboard /hunts/dashboard/]']);
  h.status = { enabled: true, reachable: false };
  await h.page.loadStatus();
  assert.deepEqual(card(), ['', '—', 'Not running']);
  h.status = { enabled: false };
  await h.page.loadStatus();
  assert.equal(card()[0], 'none');
});

test('a shared link opens that engine page', async () => {
  const h = await opened({ url: '/hunts/function/tasks/detail/?id=3' });
  assert.deepEqual(h.loads, ['/hunt/function/tasks/detail/?id=3']);
  assert.equal(h.address(), '/hunts/function/tasks/detail/?id=3');
  assert.equal(h.els['hunt-state'].hidden, true);
  assert.equal(h.item('AutoAi runs').classList.contains('active'), true);
  assert.equal(h.pushes.length, 0);
  assert.equal(h.frame.attrs.allow.includes('clipboard-write'), true);
  assert.equal('sandbox' in h.frame.attrs, false, 'a sandbox would block the shared login and downloads');
});

// As the engine writes them into notifications and the answers of its chat bot.
test('links in messages open their page', async () => {
  for (const [link, item] of [['/function/tasks/detail?id=3', 'AutoAi runs'], ['/function/findings/detail?id=5', 'nav-findings'],
    ['/system/intercept/approvals', 'Approvals']]) {
    const h = await opened({ url: `/hunts${link}` });
    assert.deepEqual(h.loads, [`/hunt${link}`]);
    assert.equal(h.address(), `/hunts${link}`);
    assert.deepEqual(h.lit(), [item], link);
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
  assert.equal(h.els['topbar-title'].textContent, 'AutoAi run results');
  assert.equal(h.document.title, 'AutoAi run results - AutoAR');
  assert.deepEqual(h.lit(), ['nav-findings']);
});

test('every page is called what its tab calls it', async () => {
  const h = await opened();
  const title = () => [h.els['topbar-title'].textContent, h.document.title];
  for (const { url, title: name } of h.page.pages()) {
    h.page.open(url.slice('/hunts'.length));
    assert.deepEqual(title(), [name, `${name} - AutoAR`], 'before the page is there');
    h.route(`${url.slice('/hunts'.length)}?page=2`, "ARTEX's name");
    assert.deepEqual(title(), [name, `${name} - AutoAR`]);
  }
  h.route('/function/findings/detail/?id=45', 'Finding #45');
  assert.deepEqual(title(), ['Finding #45', 'Finding #45 - AutoAR']);
});

test('a menu click moves the loaded frame instead of reloading it', async () => {
  const h = await opened();
  h.item('Agents').click();
  const nav = h.posts.at(-1);
  assert.deepEqual([nav.type, nav.path, nav.origin], ['autoar-hunt:navigate', '/system/agents/', ORIGIN]);
  assert.equal(h.loads.length, 1);
  assert.deepEqual(h.pushes, ['/hunts/system/agents/'], 'the engine adds no history entry for it');
  h.route('/system/agents', 'Agent');
  h.fire(4000);
  assert.equal(h.loads.length, 1);
});

test('a frame that ignores the message is loaded instead', async () => {
  const h = await opened();
  h.item('Agents').click();
  h.fire(4000);
  assert.deepEqual(h.loads.at(-1), '/hunt/system/agents/');
});

test('arriving from another view adds one entry, and back restores the page', async () => {
  const h = await opened();
  h.window.state.view = 'scans';
  h.page.leave();
  h.setURL('/scans');
  assert.equal(h.document.title, 'AutoAR Dashboard');
  assert.deepEqual(h.lit(), []);
  h.route('/function/tasks/detail/?id=9', 'x'); // a hidden frame never moves the address
  assert.equal(h.address(), '/scans');
  h.item('Evidence').click();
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
  h.page.open('/chat/');
  h.fire(4000);
  h.frame.contentDocument.querySelector = () => ({ getAttribute: () => 'The AutoAi engine is not answering.' });
  h.loaded();
  assert.equal(h.document.title, 'AutoAi chat - AutoAR');
  assert.equal(h.els['topbar-title'].textContent, 'AutoAi chat');
});

test('an AutoAR error page inside the frame becomes the error state', async () => {
  const h = harness({ url: '/hunts/chat/' });
  h.page.init();
  h.window.navigateTo('hunt-engine');
  await flush();
  h.frame.contentDocument.querySelector = () => ({ getAttribute: () => 'The AutoAi engine is not answering.' });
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
  assert.equal(h.window.viewForPath('/quick-hunts'), 'quick-hunts');
  assert.equal(h.window.viewForPath('/ui/quick-hunts/'), 'quick-hunts');
  assert.equal(h.window.pathForView('quick-hunts'), '/quick-hunts');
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
