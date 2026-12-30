const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const html = fs.readFileSync(path.join(root, 'internal/api/ui/index.html'), 'utf8');
const sidebarMatch = html.match(/<nav class="sidebar-nav"[^>]*>([\s\S]*?)<\/nav>/);
assert.ok(sidebarMatch, 'sidebar navigation exists');
const sidebar = sidebarMatch[1];

const PAGE = ['overview', 'scans', 'findings', 'ai-agent', 'hunt-section', 'test-accounts', 'monitor', 'assets', 'cve-radar', 'blind-xss', 'mobile', 'securitylab', 'money', 'tasks', 'settings'].map((id) => `nav-${id}`);

// menu runs the script on a stand-in of the list: entries 30 high, one below the other.
function menu(saved = {}) {
  const store = Object.fromEntries(Object.entries(saved).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]));
  const on = {};
  const entry = (id) => {
    const classes = new Set();
    return {
      id, attrs: {}, classes, dataset: { label: id },
      head: id === 'nav-hunt-section' ? { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } } : null,
      classList: { add: (c) => classes.add(c), remove: (...c) => c.forEach((x) => classes.delete(x)) },
      querySelector() { return this.head; },
      setAttribute(k, v) { this.attrs[k] = v; },
      contains(el) { return el === this || (!!el && el === this.head); },
      getBoundingClientRect() { return { top: nav.children.indexOf(this) * 30, height: 30 }; },
      after(el) { nav.place(el, () => nav.children.indexOf(this) + 1); },
      before(el) { nav.place(el, () => nav.children.indexOf(this)); },
    };
  };
  const nav = {
    dataset: {}, children: PAGE.map(entry), parentElement: { scrollTop: 0, getBoundingClientRect: () => ({ top: 0, bottom: 1000 }) },
    get lastElementChild() { return this.children.at(-1); },
    place(el, at) { this.children.splice(this.children.indexOf(el), 1); this.children.splice(at(), 0, el); },
    appendChild(el) { this.place(el, () => this.children.length); },
    contains(el) { return this.children.some((c) => c.contains(el)); },
    querySelectorAll() { return this.children.filter((c) => c.classes.has('drop-before') || c.classes.has('drop-after')); },
    addEventListener(type, fn) { on[type] = fn; },
  };
  const window = {};
  const get = (id) => nav.children.find((el) => el.id === id);
  vm.runInNewContext(fs.readFileSync(path.join(root, 'internal/api/ui/pages/sidebar-customize.js'), 'utf8'), {
    window, document: { getElementById: (id) => (id === 'nav-list' ? nav : get(id)) },
    localStorage: { getItem: (k) => store[k] ?? null, setItem(k, v) { store[k] = v; } },
  });
  window.SidebarCustomize.init();
  const order = () => nav.children.map((el) => el.id);
  // drag takes one entry over another, to its upper or lower half, or into the empty space below.
  const drag = (id, to, half) => {
    const el = get(id);
    const over = to ? get(to) : nav;
    const event = { target: over, clientY: to ? order().indexOf(to) * 30 + (half === 'lower' ? 25 : 5) : 900, dataTransfer: { setData() {} }, preventDefault() { this.kept = true; } };
    on.dragstart({ target: el.head || el, dataTransfer: event.dataTransfer });
    on.dragover(event);
    const marks = nav.children.filter((c) => c.classes.has('drop-before') || c.classes.has('drop-after')).map((c) => `${c.id} ${[...c.classes].filter((x) => x.startsWith('drop')).join()}`);
    on.drop(event);
    on.dragend({});
    assert.ok(nav.children.every((c) => c.classes.size === 0), 'no mark is left');
    return marks;
  };
  return { nav, on, store, order, drag, get, saved: () => JSON.parse(store['autoar.sidebar.order'] || 'null') };
}

test('the menu is one flat list without groups', () => {
  assert.deepEqual(menu().order(), PAGE);
  assert.doesNotMatch(sidebar, /nav-section|nav-pinned/);
  const list = sidebar.slice(sidebar.indexOf('<div id="nav-list">') + '<div id="nav-list">'.length);
  const top = [];
  let depth = 0;
  for (const [tag, id] of list.matchAll(/<div(?:[^>]*? id="([^"]+)")?[^>]*>|<\/div>/g)) {
    if (tag === '</div>') depth -= 1;
    else { if (depth === 0) top.push(id); depth += 1; }
  }
  assert.deepEqual(top, PAGE);
});

test('Quick hunts is in the AutoAi group behind the runs, and is a page of its own for members too', () => {
  const group = sidebar.slice(sidebar.indexOf('id="hunt-subnav"'), sidebar.indexOf('id="nav-test-accounts"'));
  assert.deepEqual(Array.from(group.matchAll(/data-label="([^"]+)" role="menuitem"/g), (m) => m[1]), ['AutoAi runs', 'Quick hunts', 'Approvals', 'Evidence', 'Agents']);
  assert.match(group, /<div class="nav-subitem" id="nav-quick-hunts" [^>]*>Quick hunts<span class="nav-badge" id="quick-hunts-badge" hidden><\/span><\/div>/);
  const ui = (f) => fs.readFileSync(path.join(root, 'internal/api', f), 'utf8');
  assert.match(ui('ui/pages/app-config-state.js'), /VIEWS: \[[^\]]*'quick-hunts'/);
  assert.match(ui('ui/pages/navigation-ui.js'), /'quick-hunts': 'Quick hunts'/);
  assert.match(ui('api.go'), /range \[\]string\{[^}]*"quick-hunts"/);
  assert.match(html, /<div class="view" id="view-quick-hunts">/);
  assert.doesNotMatch(ui('ui/pages/router-navigation.js') + ui('ui/pages/app-exports.js'), /quick-hunts/, 'closed to nobody');
});

test('an entry goes to any place, and the browser remembers the order', () => {
  const m = menu();
  for (const el of m.nav.children) assert.equal((el.head || el).attrs.draggable, 'true', el.id);
  assert.deepEqual(m.drag('nav-money', 'nav-overview', 'upper'), ['nav-overview drop-before']);
  assert.deepEqual(m.drag('nav-tasks', 'nav-money', 'lower'), ['nav-money drop-after']);
  m.drag('nav-scans', 'nav-tasks', 'lower');
  m.drag('nav-hunt-section', null);
  m.drag('nav-overview', 'nav-findings', 'lower');
  const mine = ['nav-money', 'nav-tasks', 'nav-scans', 'nav-findings', 'nav-overview'];
  assert.deepEqual(m.order().slice(0, 5), mine);
  assert.equal(m.order().at(-1), 'nav-hunt-section');
  assert.deepEqual(m.saved(), m.order());
  assert.deepEqual(menu(m.store).order(), m.order(), 'after a reload');
  assert.deepEqual(m.drag('nav-money', 'nav-money', 'lower'), [], 'dropped on itself');
  assert.deepEqual(m.order().slice(0, 5), mine);
});

test('a file dragged over the menu is not taken for an entry', () => {
  const m = menu();
  const event = { target: m.get('nav-tasks'), clientY: 0, preventDefault() { assert.fail('taken'); } };
  m.on.dragover(event);
  m.on.drop(event);
  assert.deepEqual([m.order(), m.saved()], [PAGE, null]);
});

test('the order survives a new entry, one that is gone and a broken record', () => {
  const mine = ['nav-money', 'nav-gone', 'nav-settings', ...PAGE.filter((id) => !['nav-money', 'nav-settings', 'nav-mobile', 'nav-overview'].includes(id))];
  const order = menu({ 'autoar.sidebar.order': mine }).order();
  assert.deepEqual(order.slice(0, 3), ['nav-overview', 'nav-money', 'nav-settings'], 'a new first one is first');
  assert.equal(order[order.indexOf('nav-blind-xss') + 1], 'nav-mobile', 'a new one is behind the one it follows');
  assert.deepEqual([...order].sort(), [...PAGE].sort());
  for (const broken of ['{', 'null', '7', '[]', '{}']) assert.deepEqual([...menu({ 'autoar.sidebar.order': broken }).order()].sort(), [...PAGE].sort(), broken);
});

test('Tasks keeps the place its former entries had', () => {
  const mine = ['nav-coverage', 'nav-findings', 'nav-engagements', ...PAGE.filter((id) => !['nav-findings', 'nav-tasks'].includes(id))];
  const order = menu({ 'autoar.sidebar.order': mine }).order();
  assert.deepEqual(order.slice(0, 2), ['nav-tasks', 'nav-findings']);
  assert.deepEqual([...order].sort(), [...PAGE].sort());
});

test('the order of the groups and the pins of 7.4 become one order', () => {
  const m = menu({
    'autoar.sidebar.order': {
      'Command center': ['nav-findings', 'nav-overview', 'nav-scans', 'nav-ai-agent', 'nav-hunt-section', 'nav-monitor'],
      Toolbox: ['nav-securitylab', 'nav-group-mobile'],
      System: ['nav-r2', 'nav-settings'],
    },
    'autoar.sidebar.pins': ['nav-money', 'nav-programs', 'nav-targets', 'nav-r2'],
  });
  assert.deepEqual(m.order(), ['nav-money', 'nav-assets', 'nav-findings', 'nav-overview', 'nav-scans', 'nav-ai-agent', 'nav-hunt-section', 'nav-test-accounts', 'nav-monitor',
    'nav-cve-radar', 'nav-blind-xss', 'nav-securitylab', 'nav-mobile', 'nav-tasks', 'nav-settings']);
  assert.deepEqual(m.saved(), m.order(), 'the pins count once');
  m.drag('nav-money', 'nav-tasks', 'lower');
  assert.deepEqual(menu(m.store).order(), m.order());
});

test('the bar above a page names it as the menu does', () => {
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(root, 'internal/api/ui/pages/navigation-ui.js'), 'utf8'), { window });
  const items = Array.from(sidebar.matchAll(/<div class="nav-item[^"]*" id="nav-(?!group-)([^"]+)" data-label="([^"]+)"/g));
  assert.equal(items.length, PAGE.length - 1, 'every entry but Hunt');
  for (const [, view, label] of items) assert.equal(window.NavigationUIPage.viewTitle(view), label);
});

test('sidebar navigation IDs are unique', () => {
  const ids = Array.from(sidebar.matchAll(/\bid="([^"]+)"/g), (match) => match[1]);
  assert.equal(new Set(ids).size, ids.length);
});

test('a fault in a page is said once, a failed request is not one', () => {
  const heard = {};
  const said = [];
  const window = { state: {}, syncMonitorUrlPatternVisibility() {}, addEventListener: (type, fn) => { heard[type] = fn; }, showToast: (...a) => said.push(a) };
  vm.runInNewContext(fs.readFileSync(path.join(root, 'internal/api/ui/pages/shell-wiring.js'), 'utf8'), {
    window, Error, document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] }, localStorage: { getItem: () => null, setItem() {} } });
  window.ShellWiringPage.wireShellOnce();
  const broken = new TypeError("Cannot read properties of undefined (reading 'x')");
  heard.unhandledrejection({ reason: broken });
  heard.error({ error: broken });
  for (const reason of [new TypeError('Failed to fetch'), new TypeError('Load failed'), new Error('HTTP 502'), 'x', undefined]) heard.unhandledrejection({ reason });
  assert.deepEqual(said, [['error', 'This page has a fault', broken.message]]);
});

test('a group stays as a person left it, and starts as the page has it', () => {
  const src = fs.readFileSync(path.join(root, 'internal/api/ui/pages/shell-wiring.js'), 'utf8');
  const start = (saved) => {
    const heads = {};
    for (const [, on, id, aria] of sidebar.matchAll(/<div class="(?:nav-item )?nav-group-head( expanded)?" id="([^"]+)"[^>]*aria-expanded="([^"]+)"/g)) {
      const classes = new Set(on ? ['expanded'] : []);
      assert.equal(aria, on ? 'true' : 'false', id);
      heads[id] = {
        id, attrs: {}, listeners: {},
        classList: { contains: (c) => classes.has(c), toggle: (c, v) => (v ? classes.add(c) : classes.delete(c)) },
        setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k] ?? null; },
        addEventListener(t, fn) { this.listeners[t] = fn; },
      };
    }
    const store = { ...saved };
    const window = { state: {}, syncMonitorUrlPatternVisibility() {}, addEventListener() {} };
    vm.runInNewContext(src, {
      window,
      document: { getElementById: () => null, querySelector: () => null, querySelectorAll: (sel) => (sel === '.nav-group-head' ? Object.values(heads) : []) },
      localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
    });
    window.ShellWiringPage.wireShellOnce();
    return { store, heads, open: () => Object.values(heads).filter((h) => h.classList.contains('expanded')).map((h) => h.id) };
  };
  const first = start({});
  const id = 'nav-group-hunt';
  assert.deepEqual([Object.keys(first.heads), first.open()], [[id], []]);
  first.heads[id].listeners.keydown({ key: 'Enter', preventDefault() {} });
  assert.deepEqual([first.heads[id].attrs.role, first.heads[id].attrs.tabindex, first.heads[id].attrs['aria-expanded']], ['button', '0', 'true']);
  const second = start(first.store);
  assert.deepEqual(second.open(), [id]);
  second.heads[id].listeners.click();
  assert.deepEqual(start(second.store).open(), []);
});

test('the search finds the pages of Hunt that the person may open, and opens the finding itself', async () => {
  const src = fs.readFileSync(path.join(root, 'internal/api/ui/pages/global-search.js'), 'utf8');
  const input = { value: '', focus() {}, addEventListener(t, fn) { this[t] = fn; } };
  const list = { innerHTML: '', querySelectorAll: () => list.links ??= Array.from(list.innerHTML.matchAll(/<a class="gs-item[^"]*" href="([^"]+)"/g), ([, href]) => ({
    getAttribute: () => href, addEventListener(t, fn) { this[t] = () => fn({ preventDefault() {} }); } })) };
  const opened = [];
  const window = {
    esc: String,
    apiFetch: async () => ({ results: [{ kind: 'finding', title: 'A bug', link: '/findings/7' }, { kind: 'domain', title: 'example.com', link: '/assets?tab=subdomains&q=x' }, { kind: 'program', title: 'Acme', link: '/ui/programs?program=acme' }] }),
    navigateTo: (view) => opened.push(view),
    viewForPath: (at) => ({ '/assets': 'assets', '/programs': 'assets', '/test-accounts': 'test-accounts' })[at],
    FindingsPage: { openDetail: (id) => opened.push(`finding ${id}`) },
    AssetsPage: { open: (link) => opened.push(link) },
    HuntEnginePage: { open: (p) => opened.push(p), pages: () => [
      { url: '/hunts/system/intercept/rules/', title: 'Interception Rules', group: 'Approvals' },
      { url: '/hunts/function/traffic/', title: 'Traffic', group: 'Evidence' }] },
  };
  const overlay = { classList: { add() {}, remove() {}, contains: () => true }, addEventListener() {}, querySelector: (sel) => (sel === '.gs-input' ? input : list) };
  vm.runInNewContext(src, { window, setTimeout: (fn) => fn(), clearTimeout() {},
    document: { createElement: () => overlay, body: { appendChild() {} }, addEventListener() {} } });
  window.globalSearchOpen();
  const find = async (q) => {
    list.links = undefined;
    input.value = q;
    input.input();
    await new Promise((r) => setImmediate(r));
    return list.querySelectorAll().map((a) => a.getAttribute());
  };
  assert.deepEqual(await find('rules'), ['/hunts/system/intercept/rules/', '/findings/7', '/assets?tab=subdomains&q=x', '/ui/programs?program=acme']);
  list.links.forEach((a) => a.click());
  assert.deepEqual(opened.splice(0), ['/system/intercept/rules/', 'findings', 'finding 7', '/assets?tab=subdomains&q=x', '/programs?program=acme']);
  input.keydown({ key: 'Enter', preventDefault() {} });
  assert.deepEqual(opened, ['/system/intercept/rules/'], 'Enter opens the first one');
  assert.deepEqual(await find('EVIDENCE'), ['/hunts/function/traffic/', '/findings/7', '/assets?tab=subdomains&q=x', '/ui/programs?program=acme']);
  window.apiFetch = async () => { throw new Error('offline'); };
  assert.deepEqual(await find('traffic'), ['/hunts/function/traffic/']);
  for (const q of ['accounts', 'test accounts', 'logins']) assert.equal((await find(q)).at(-1), '/ui/test-accounts', q);
  opened.length = 0;
  list.links.at(-1).click();
  assert.deepEqual(opened, ['test-accounts']);
  await find('nothing');
  assert.match(list.innerHTML, /Search failed/);
});

test('the server load is one line in the footer, not a block of the sidebar', () => {
  const footer = html.match(/<div class="sidebar-footer">[\s\S]*?<a class="source-link"/)[0];
  assert.match(footer, /id="status-text"[\s\S]*id="sidebar-load"/);
  assert.doesNotMatch(html, /sidebar-metrics|metric-bar|Performance</);
});

test('a low window shows the whole menu: closer entries, and the narrow strip scrolls', () => {
  const css = fs.readFileSync(path.join(root, 'internal/api/ui/styles.css'), 'utf8');
  assert.match(css, /max-height: 830px\) \{[\s\S]*?#nav-list > \.nav-item[^}]*padding-block/);
  assert.match(css, /\.sidebar\.collapsed \.sidebar-nav \{\s*overflow: hidden auto;/);
});
