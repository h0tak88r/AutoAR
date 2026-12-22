// Regression coverage for the security/UI audit fixes.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const load = (name) => fs.readFileSync(path.join(uiDir, name), 'utf8');

test('role navigation is restored when an admin signs in after a member', () => {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, { style: {} });
      return elements.get(id);
    },
  };
  const window = {};
  vm.runInNewContext(load('dashboard-bootstrap.js'), { window, document, console });
  const nav = window.DashboardBootstrapPage.applyRoleNav;
  const shown = (id) => document.getElementById(id).style.display === '';
  // Every page but Settings and Money Management is open to members.
  const memberPages = ['nav-targets', 'nav-cve-radar', 'nav-ports', 'nav-blind-xss', 'nav-tasks', 'nav-coverage',
    'nav-monitor', 'nav-r2', 'nav-report-templates', 'nav-programs', 'nav-section-workspace', 'nav-group-system',
    'sidebar-metrics', 'discovered-assets-panel'];
  nav({ role: 'member' });
  memberPages.forEach((id) => assert.ok(shown(id), `${id} hidden from a member`));
  assert.equal(document.getElementById('nav-money').style.display, 'none');
  assert.equal(document.getElementById('nav-settings').style.display, 'none', 'settings hidden from a member');
  // The actions on those pages are the member's too.
  ['retry-cnames-btn', 'import-subs-btn', 'plookup-sync-btn', 'report-templates-import-btn',
    'report-templates-add-btn', 'report-template-save-btn'].forEach((id) => assert.ok(shown(id), `${id} hidden from a member`));
  nav({ role: 'admin' });
  memberPages.concat(['nav-money', 'nav-settings', 'retry-cnames-btn', 'report-templates-add-btn']).forEach((id) => assert.ok(shown(id), `${id} hidden from an admin`));
  nav({ role: 'member' });
  assert.equal(document.getElementById('nav-money').style.display, 'none');
  assert.equal(document.getElementById('nav-settings').style.display, 'none');
  assert.ok(shown('report-templates-add-btn'));
  assert.ok(shown('nav-targets'));
});

test('the member-hidden view list is exactly Settings and Money Management', () => {
  const window = {};
  vm.runInNewContext(load('dashboard-bootstrap.js'), { window, document: { getElementById: () => null }, console });
  assert.deepEqual([...window.MEMBER_HIDDEN_VIEWS], ['money', 'settings']);
  // Deep links use the same list (router-navigation.js), also as the fallback
  // when the bootstrap has not run.
  const router = load('router-navigation.js');
  assert.match(router, /const memberHidden = window\.MEMBER_HIDDEN_VIEWS \|\| \['money', 'settings'\];/);
  assert.doesNotMatch(router, /\['r2', 'report-templates', 'monitor', 'money'\]/);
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
  const localStorage = { getItem: (k) => (k === 'autoar.sidebar.pins' ? '["nav-findings","nav-money"]' : null), setItem() {} };
  const window = { state: {} };
  const ctx = { window, document, localStorage, console };
  vm.runInNewContext(load('sidebar-customize.js'), ctx);
  vm.runInNewContext(load('dashboard-bootstrap.js'), ctx);
  const pinned = () => document.getElementById('nav-pinned').children.map((c) => c.id);
  window.SidebarCustomize.init();
  assert.deepEqual(pinned(), ['nav-findings-pin', 'nav-money-pin']);
  window.DashboardBootstrapPage.applyRoleNav({ role: 'member' });
  assert.deepEqual(pinned(), ['nav-findings-pin']);
  window.DashboardBootstrapPage.applyRoleNav({ role: 'admin' });
  assert.deepEqual(pinned(), ['nav-findings-pin', 'nav-money-pin']);
});

test('canControlScan: everyone controls every scan they can see', () => {
  const window = { state: { _me: { role: 'member', username: 'alice' } } };
  vm.runInNewContext(load('dashboard-bootstrap.js'), { window, document: { getElementById: () => null }, console });
  for (const by of ['alice', 'bob', '', 'system']) assert.equal(window.canControlScan({ created_by: by }), true, by);
  assert.equal(window.canControlScan(null), false, 'no scan, nothing to control');
  window.state._me = { role: 'admin', username: 'root' };
  assert.equal(window.canControlScan({ created_by: 'bob' }), true);
});

test('session transitions explicitly clear the admin asset inventory', () => {
  let cleared = 0;
  const window = { ProgramAssetsPage: { clearSessionState() { cleared += 1; } } };
  const document = { getElementById() { return null; } };
  vm.runInNewContext(load('dashboard-bootstrap.js'), { window, document, console });
  const state = { config: { version: 'test', auth_enabled: true } };
  window.DashboardBootstrapPage.clearSessionState(state);
  assert.equal(cleared, 1);
  assert.equal(state._me, null);
});

test('file preview uses a delegated listener instead of executable filename HTML', () => {
  const listeners = {};
  const grid = {
    innerHTML: '', dataset: {},
    addEventListener(type, fn) { listeners.grid = fn; },
    contains() { return true; },
  };
  const inputs = Object.fromEntries(['scan-file-search', 'scan-file-size', 'scan-file-type'].map((id) => [id, {
    value: '', addEventListener(type, fn) { listeners[id] = fn; },
  }]));
  const document = { getElementById(id) { return id === 'filtered-file-grid' ? grid : inputs[id]; } };
  const payload = "x');window.__xss=true;//";
  const previews = [];
  const window = {
    esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    fmtSize: () => '1 B',
    filterScanFiles: (files) => files,
    loadScanFilePreview: (...args) => previews.push(args),
  };
  vm.runInNewContext(load('scan-detail-assets.js'), { window, document, console });
  window.wireScanDetailFilters('scan-1', [{ file_name: payload, size_bytes: 1, is_json: false }]);
  listeners['scan-file-search']();
  assert.ok(grid.innerHTML.includes('data-file-name='));
  assert.ok(!grid.innerHTML.includes('onclick='));
  assert.equal(typeof listeners.grid, 'function');
  listeners.grid({ target: { closest: () => ({ dataset: { fileName: payload } }) } });
  assert.deepEqual(previews, [['scan-1', payload]]);
});

test('Settings Save all restores values after each section re-renders', async () => {
  const ids = ['setting-one', 'setting-two'];
  const saved = [];
  let rows = [];
  const inputs = new Map();
  const document = {
    getElementById(id) {
      if (id === 'settings-container') return root;
      if (id === 'settings-dirty-save') return saveAllButton;
      return inputs.get(id) || null;
    },
  };
  const saveAllButton = { disabled: false, textContent: 'Save all' };
  const root = { querySelectorAll: () => rows.filter((row) => row.isDirty) };

  function render(values) {
    rows = [];
    inputs.clear();
    ids.forEach((id, index) => {
      const row = {
        isDirty: values[index] !== null,
        querySelectorAll: () => [input],
        querySelector: () => saveButton,
      };
      const input = {
        id, value: values[index] || '', type: 'text', readOnly: false,
        closest: () => row,
      };
      const saveButton = {
        click() {
          saved.push(document.getElementById(id).value);
          // Reproduce the Settings handlers that replace the entire DOM after
          // every successful save; the second row must still retain its value.
          const next = ids.map((other) => other === id ? null : '');
          render(next);
        },
      };
      rows.push(row);
      inputs.set(id, input);
    });
  }
  render(['first value', 'second value']);
  const window = {};
  vm.runInNewContext(load('settings.js'), { window, document, console, setTimeout, clearTimeout });
  await window.SettingsPage.saveAllDirty();
  assert.deepEqual(saved, ['first value', 'second value']);
  assert.equal(saveAllButton.disabled, false);
});

test('Money stat subtitle primitives are HTML escaped', () => {
  const source = load('money.js');
  assert.ok(source.includes('${esc(c.subMetricClass)}'));
  assert.ok(source.includes('${esc(c.subMetric)}'));
  assert.ok(source.includes('${esc(c.sub)}'));
  assert.ok(!source.includes('<div class="money-stat-sub">${c.sub}</div>'));
});

test('subfinder clear control passes only its env, not JSON-quoted text in the event attribute', () => {
  const source = load('settings.js');
  assert.match(source, /clearSubfinderKey\('\$\{p\.env\}'\)/);
  assert.doesNotMatch(source, /clearSubfinderKey\('\$\{p\.env\}', \$\{JSON\.stringify/);
  assert.match(source, /async function clearSubfinderKey\(env\)/);
  assert.match(source, /SUBFINDER_PROVIDERS\.find/);
});
