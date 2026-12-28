const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');

function loadSettings(extra = {}) {
  const toasts = [];
  const fetches = [];
  const window = {
    state: { _me: { role: 'admin' } },
    showToast: (kind, title, msg) => toasts.push({ kind, title, msg }),
    apiFetch: (url, opts) => {
      fetches.push({ url, opts });
      if (extra.apiFetch) return extra.apiFetch(url, opts);
      return Promise.resolve({ plans: [] });
    },
    uiConfirm: () => Promise.resolve(true),
    renderReportTemplates: () => {},
    ...extra.window,
  };
  const els = {};
  const document = {
    getElementById: (id) => els[id] || extra.getElementById?.(id) || null,
    querySelectorAll: () => [],
  };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  return { page: window.SettingsPage, toasts, fetches, window, els };
}

test('claude-plans tab icon exists in TAB_ICONS', () => {
  assert.match(source, /'claude-plans':\s*'cpu'/);
});

test('claudePlansSection markup has the add-form and list container', () => {
  assert.match(source, /addForm\('claude-plan-form'/);
  assert.match(source, /id="claude-plans-list"/);
  assert.match(source, /id: 'cp-label'/);
  assert.match(source, /id: 'cp-token'/);
  assert.match(source, /Add account/);
});

test('nav shows Claude Plans for both admin and member', () => {
  assert.match(source, /navBtn\('claude-plans'/);
});

test('member view includes claudePlansSection', () => {
  assert.match(source, /claudePlansSection\(\)/);
  assert.match(source, /loadClaudePlans\(\)/);
});

test('saveClaudePlan is exposed on SettingsPage', () => {
  const { page } = loadSettings();
  assert.equal(typeof page.saveClaudePlan, 'function');
});

test('toggleClaudePlan is exposed on SettingsPage', () => {
  const { page } = loadSettings();
  assert.equal(typeof page.toggleClaudePlan, 'function');
});

test('deleteClaudePlan is exposed on SettingsPage', () => {
  const { page } = loadSettings();
  assert.equal(typeof page.deleteClaudePlan, 'function');
});

test('token is type=password in the form', () => {
  assert.match(source, /id: 'cp-token'[^}]*secret: true/);
});
