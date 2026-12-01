// Regression coverage for the security/UI audit fixes backported to master.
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
  nav({ role: 'member' });
  assert.equal(document.getElementById('nav-targets').style.display, 'none');
  assert.equal(document.getElementById('nav-group-system').style.display, 'none');
  assert.equal(document.getElementById('nav-group-bb').style.display, 'none');
  nav({ role: 'admin' });
  assert.equal(document.getElementById('nav-targets').style.display, '');
  assert.equal(document.getElementById('nav-cve-radar').style.display, '');
  assert.equal(document.getElementById('nav-group-system').style.display, '');
  assert.equal(document.getElementById('nav-group-bb').style.display, '');
  nav({ role: 'member' });
  assert.equal(document.getElementById('nav-targets').style.display, 'none');
  assert.equal(document.getElementById('nav-programs').style.display, 'none');
});

test('file preview uses a delegated listener instead of executable filename HTML', () => {
  const listeners = {};
  const grid = {
    innerHTML: '', dataset: {},
    addEventListener(type, fn) { listeners.grid = fn; },
    contains() { return true; },
  };
  const inputs = Object.fromEntries(['scan-file-search', 'scan-module-filter', 'scan-category-filter', 'scan-type-filter'].map((id) => [id, {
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
