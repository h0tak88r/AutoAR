// Mobile: three auditors behind one strip of tabs, each in a frame of its own.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { read } = require('./assets-page.js');

const SRC = { apk: '/ui/apkauditor/?mode=android&theme=light', ipa: '/ui/ipaauditor/?mode=ios&theme=light', adb: '/ui/adbauditor/?mode=adb&theme=light' };

function open(at, store = {}) {
  const visited = [at], parts = {}, loads = [], cookies = [], told = [];
  const part = (id) => (parts[id] ||= {
    dataset: {}, attrs: {}, on: {}, hidden: true, classes: new Set(),
    get classList() { return { toggle: (c, on) => this.classes[on ? 'add' : 'delete'](c) }; },
    set innerHTML(html) { this.html = html; },
    setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return this.attrs[k] ?? null; }, set src(v) { this.attrs.src = v; loads.push(v); },
    addEventListener(type, fn) { this.on[type] = fn; }, focus() { this.focused = true; },
  });
  const window = { state: {}, localTokenGet: () => 't', setAuditorTokenCookies: (t) => cookies.push(t), currentTheme: () => 'light', tellFrameTheme: (f) => told.push(f) };
  vm.runInNewContext(read('pages/mobile.js'), {
    window, document: { getElementById: part }, location: { get pathname() { return visited.at(-1); } },
    history: { pushState: (_, __, url) => visited.push(url), replaceState: (_, __, url) => { visited[visited.length - 1] = url; } },
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
  });
  window.MobilePage.load();
  const shown = () => Object.keys(SRC).filter((t) => !part(`${t}auditor-frame`).hidden && part(`mb-tab-${t}`).classes.has('on')).join();
  return { window, part, visited, loads, cookies, told, store, shown, click: (mb) => part('mb-tabs').on.click({ target: { closest: () => ({ dataset: { mb } }) } }) };
}

test('one strip with the three auditors, and a frame for every tab', () => {
  const p = open('/mobile');
  assert.deepEqual([...p.part('mb-tabs').html.matchAll(/data-mb="(\w+)"[^>]*>([^<]+)</g)].map((m) => [m[1], m[2]]), [['apk', 'APK Auditor'], ['ipa', 'IPA Auditor'], ['adb', 'ADB Auditor']]);
  const html = read('index.html');
  // The APK and IPA auditors read files of strangers: their frames have no access to the dashboard.
  for (const t of ['apk', 'ipa']) assert.match(html, new RegExp(`<iframe id="${t}auditor-frame"[^>]* sandbox="(?![^"]*allow-same-origin)[^"]*allow-scripts[^"]*"`), t);
  assert.match(html, /<iframe id="adbauditor-frame"/);
  assert.match(html, /<script defer src="\/ui\/pages\/mobile\.js"><\/script>/);
  assert.match(read('pages/polling.js'), /case 'mobile': window\.MobilePage\.load\(\)/);
});

test('an auditor loads when its tab first opens and keeps its work', () => {
  const p = open('/mobile/ipa');
  assert.deepEqual([p.shown(), p.loads, p.visited], ['ipa', [SRC.ipa], ['/mobile/ipa']]);
  p.click('adb');
  p.click('ipa');
  assert.deepEqual([p.shown(), p.loads, p.visited], ['ipa', [SRC.ipa, SRC.adb], ['/mobile/ipa', '/mobile/adb', '/mobile/ipa']]);
  assert.ok(p.cookies.length && p.cookies.every((t) => t === 't'));
  p.visited.pop();
  p.window.MobilePage.load();
  assert.equal(p.shown(), 'adb', 'Back leads to the tab before');
});

test('the bare address opens the last auditor', () => {
  for (const at of ['/mobile', '/ui/mobile/', '/mobile/none', '/mobile/constructor']) {
    const p = open(at);
    assert.deepEqual([p.shown(), p.visited], ['apk', ['/mobile/apk']], at);
  }
  assert.equal(open('/mobile', { 'mb.tool': 'adb' }).shown(), 'adb');
  assert.equal(open('/mobile', { 'mb.tool': 'gone' }).shown(), 'apk');
});

test('the arrow keys walk over the tabs without filling the history', () => {
  const p = open('/mobile/apk');
  const key = (k) => { p.part('mb-tabs').on.keydown({ key: k, target: { dataset: { mb: p.shown() } }, preventDefault() {} }); return p.shown(); };
  assert.deepEqual([key('ArrowLeft'), key('ArrowRight'), key('End'), key('Home'), key('x')], ['adb', 'apk', 'adb', 'apk', 'apk']);
  assert.deepEqual([p.visited.length, p.part('mb-tab-apk').focused, p.part('mb-tab-ipa').tabIndex], [1, true, -1]);
});

test('its addresses lead to the page', () => {
  const window = {};
  vm.runInNewContext(read('pages/router-core.js'), { window, document: {}, location: { pathname: '/' } });
  assert.deepEqual(['/mobile', '/mobile/ipa', '/ui/mobile/adb'].map((p) => window.viewForPath(p)), ['mobile', 'mobile', 'mobile']);
  assert.equal(window.pathForView('mobile'), '/mobile');
});

test('an auditor is told the theme again once loaded', () => {
  const p = open('/mobile/ipa');
  p.part('ipaauditor-frame').on.load();
  assert.deepEqual(p.told, [p.part('ipaauditor-frame')]);
});

test('a change of theme reaches the sandboxed frames, which only "*" does', () => {
  const sent = [], attrs = {};
  const frame = (name, sandboxed) => ({ hasAttribute: () => sandboxed, contentWindow: { postMessage: (m, to) => sent.push([name, m.theme, to]) } });
  const window = { location: { origin: 'https://example.com' } };
  vm.runInNewContext(read('pages/theme.js'), {
    window, localStorage: { getItem: () => 'light', setItem() {} }, requestAnimationFrame() {},
    document: {
      documentElement: { setAttribute: (k, v) => { attrs[k] = v; }, getAttribute: (k) => attrs[k] ?? null, removeAttribute: (k) => { delete attrs[k]; } },
      getElementById: () => null, createElement: () => ({ append() {} }), createTextNode: (t) => t, head: { append() {} }, body: {},
      querySelectorAll: () => [frame('apk', true), frame('adb', false)],
    },
  });
  assert.equal(window.currentTheme(), 'light');
  window.toggleTheme();
  assert.deepEqual(sent, [['apk', 'graphite', '*'], ['adb', 'graphite', 'https://example.com']]);
});

// The auditor's own copy of the theme (ui/auditor/theme.js).
function inFrame({ search = '', saved = null, storage = true } = {}) {
  const root = { theme: null, setAttribute(_, v) { this.theme = v; } };
  let message;
  const parent = {};
  vm.runInNewContext(read('auditor/theme.js'), {
    URLSearchParams, location: { search }, document: { documentElement: root },
    window: { parent, addEventListener: (_, fn) => { message = fn; } },
    localStorage: { getItem: () => { if (!storage) throw new Error('SecurityError'); return saved; } },
  });
  return { root, parent, send: (theme, source = parent) => message({ source, data: { type: 'autoar-theme', theme } }) };
}

test('an auditor takes its theme from the address, else the stored one, else light', () => {
  assert.equal(inFrame({ search: '?mode=ios&theme=midnight', saved: 'graphite' }).root.theme, 'midnight');
  assert.equal(inFrame({ saved: 'graphite' }).root.theme, 'graphite');
  assert.equal(inFrame({ search: '?theme=pink', storage: false }).root.theme, 'light');
});

test('an auditor follows the dashboard, for the three names only', () => {
  const f = inFrame({ storage: false });
  f.send('graphite');
  f.send('<script>');
  f.send('midnight', {});
  assert.equal(f.root.theme, 'graphite');
  for (const t of ['apkauditor', 'ipaauditor', 'adbauditor']) assert.match(read(`${t}/index.html`), /<script src="\.\.\/auditor\/theme\.js"><\/script>/, t);
});

test('every colour an auditor names has a value, and no button is left without a label', () => {
  const pages = {
    apkauditor: ['apkauditor/index.html', 'apkauditor/src/styles.css', 'apkauditor/src/main.js'],
    ipaauditor: ['ipaauditor/index.html'],
    adbauditor: ['adbauditor/index.html', 'adbauditor/js/app.js'],
  };
  for (const [name, files] of Object.entries(pages)) {
    const text = files.map(read).join('\n');
    const all = text + read('auditor/theme.css');
    const unset = [...text.matchAll(/var\((--[\w-]+)\)/g)].map((m) => m[1]).filter((v) => !all.includes(`${v}:`));
    assert.deepEqual([...new Set(unset)], [], name);
    assert.doesNotMatch(text, /<button\b[^<]*>\s*(' \+\s*)?<\/button>/, name);
    assert.doesNotMatch(text, /\?\s*'disabled'\s*:\s*''\)\s*\+\s*'><\/button>/, name);
  }
});
