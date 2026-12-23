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

test('sidebar uses explicit workflow categories in reading order', () => {
  const labels = Array.from(sidebar.matchAll(/<div class="nav-section-label">([^<]+)<\/div>/g), (match) => match[1]);
  assert.deepEqual(labels, ['Command center', 'Bug bounty', 'Toolbox', 'Workspace']);
});

function section(label) {
  const marker = `<div class="nav-section-label">${label}</div>`;
  const start = sidebar.indexOf(marker);
  assert.notEqual(start, -1, `${label} section exists`);
  const next = sidebar.indexOf('<div class="nav-section"', start + marker.length);
  return sidebar.slice(start, next === -1 ? sidebar.length : next);
}

test('one entry for what belongs together, and no group with one page in it', () => {
  const entries = (label) => Array.from(section(label).matchAll(/<div class="nav-item[^"]*" id="nav-([^"]+)"/g), (m) => m[1]);
  assert.deepEqual(entries('Bug bounty'), ['assets', 'cve-radar', 'blind-xss']);
  assert.deepEqual(entries('Toolbox'), ['group-mobile', 'securitylab']);
  assert.deepEqual(entries('Workspace'), ['money', 'tasks', 'coverage', 'settings']);
});

test('a page that is a part of another one now stays pinned as that one, once', () => {
  const saved = { 'autoar.sidebar.pins': '["nav-programs","nav-targets","nav-r2","nav-keyhacks","nav-money"]' };
  const window = { state: {} };
  const pinned = { style: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, setAttribute() {}, children: [], querySelectorAll: () => [], appendChild(el) { this.children.push(el.id); } };
  const entry = (id) => ({ id, dataset: {}, style: {}, classList: { add() {}, remove() {}, contains: () => false, toggle() {} }, cloneNode() { return entry(id); }, querySelector: () => null, querySelectorAll: () => [], appendChild() {}, setAttribute() {}, removeAttribute() {}, addEventListener() {} });
  vm.runInNewContext(fs.readFileSync(path.join(root, 'internal/api/ui/pages/sidebar-customize.js'), 'utf8'), {
    window, console,
    document: { getElementById: (id) => (id === 'nav-pinned' ? pinned : sidebar.includes(`id="${id}"`) ? entry(id) : null), querySelectorAll: () => [], createElement: () => entry('') },
    localStorage: { getItem: (k) => saved[k] ?? null, setItem() {} },
  });
  window.SidebarCustomize.init();
  assert.deepEqual(pinned.children.filter(Boolean), ['nav-assets-pin', 'nav-securitylab-pin', 'nav-money-pin']);
});

test('the bar above a page names it as the menu does', () => {
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(root, 'internal/api/ui/pages/navigation-ui.js'), 'utf8'), { window });
  const items = Array.from(sidebar.matchAll(/<div class="nav-(?:item|subitem)[^"]*" id="nav-(?!group-)([^"]+)" data-label="([^"]+)"/g));
  assert.ok(items.length > 15, `${items.length} entries`);
  for (const [, view, label] of items) assert.equal(window.NavigationUIPage.viewTitle(view), label);
});

test('sidebar navigation IDs remain unique after regrouping', () => {
  const ids = Array.from(sidebar.matchAll(/\bid="([^"]+)"/g), (match) => match[1]);
  assert.equal(new Set(ids).size, ids.length);
});

test('a group stays as a person left it, and starts as the page has it', () => {
  const src = fs.readFileSync(path.join(root, 'internal/api/ui/pages/shell-wiring.js'), 'utf8');
  const start = (saved) => {
    const heads = {};
    for (const [, on, id, aria] of sidebar.matchAll(/<div class="(?:nav-item )?nav-group-head(?: nav-subhead)?( expanded)?" id="([^"]+)"[^>]*aria-expanded="([^"]+)"/g)) {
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
    const window = { state: {}, syncMonitorUrlPatternVisibility() {} };
    vm.runInNewContext(src, {
      window,
      document: { getElementById: () => null, querySelector: () => null, querySelectorAll: (sel) => (sel === '.nav-group-head' ? Object.values(heads) : []) },
      localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
    });
    window.ShellWiringPage.wireShellOnce();
    return { store, heads, open: () => Object.values(heads).filter((h) => h.classList.contains('expanded')).map((h) => h.id) };
  };
  const first = start({});
  assert.equal(Object.keys(first.heads).length, 2 + 6, 'Hunt with its six groups, and Mobile');
  assert.deepEqual(first.open(), ['hunt-group-overview', 'hunt-group-engagements']);
  first.heads['hunt-group-overview'].listeners.click();
  const evidence = first.heads['hunt-group-evidence'];
  evidence.listeners.keydown({ key: 'Enter', preventDefault() {} });
  assert.deepEqual([evidence.attrs.role, evidence.attrs.tabindex, evidence.attrs['aria-expanded']], ['button', '0', 'true']);
  assert.deepEqual(start(first.store).open(), ['hunt-group-engagements', 'hunt-group-evidence']);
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
      { url: '/hunts/system/intercept/rules/', title: 'Interception Rules', group: 'Guardrails' },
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
  for (const q of ['accounts', 'test accounts', 'engagements', 'hunt']) assert.equal((await find(q)).at(-1), '/ui/test-accounts', `${q}: the entry of the Hunt menu that is AutoAR's own`);
  opened.length = 0;
  list.links.at(-1).click();
  assert.deepEqual(opened, ['test-accounts']);
  await find('nothing');
  assert.match(list.innerHTML, /Search failed/);
});
