// Settings → Hunt Connectors: a connector that hunts do not get says so, and saving it
// again gives it to them.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');
const plain = (v) => JSON.parse(JSON.stringify(v));

// stub is an element of the page with what settings.js uses of one.
const stub = () => ({ value: '', innerHTML: '', textContent: '', dataset: {}, style: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
  querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, setAttribute() {}, scrollIntoView() {}, focus() {} });

// open draws Settings with these connectors.
async function open(connectors) {
  const elements = {};
  const element = (id) => (elements[id] ||= stub());
  const saved = [];
  const clicks = {}; // the buttons of the list, by the attribute they carry
  const list = element('conn-list');
  list.querySelectorAll = (selector) => [...list.innerHTML.matchAll(new RegExp(selector.slice(1, -1) + '="([^"]*)"', 'g'))]
    .map(([, id]) => ({ getAttribute: () => id, addEventListener: (_, f) => { clicks[selector + id] = f; } }));
  const window = {
    state: { view: 'settings', config: {}, _me: { username: 'ann', role: 'admin', is_admin: true } },
    location: { pathname: '/settings', search: '' },
    showToast() {}, renderReportTemplates() {},
    uiIcon: () => '',
    apiFetch: async (route) => (route === '/api/hunt/connectors' ? { connectors, sensitive_allowed: false } : {}),
    apiPost: async (_, body) => { saved.push(plain(body)); },
  };
  const ctx = { window, document: { getElementById: element, querySelectorAll: () => [] }, console, setTimeout, clearTimeout, URLSearchParams };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  window.SettingsPage.renderSettings();
  await new Promise(setImmediate);
  return { element, saved, rows: list.innerHTML.split('<div data-conn ').slice(1), edit: (id) => clicks['[data-conn-edit]' + id](), save: window.SettingsPage.saveConnector };
}

test('a connector that does not open is used again once its address and token are entered', async () => {
  const about = 'Edit it and enter its address and token again: a stored secret does not open';
  const x = await open([{ id: 'mcp_server_docs', kind: 'mcp_server', enabled: false, sensitive: false, description: about }]);
  assert.match(x.rows[0], new RegExp(about));
  assert.match(x.rows[0], /no token · Not used by hunts until you save it again</);
  x.edit('mcp_server_docs');
  assert.equal(x.element('conn-endpoint').value, '');
  x.element('conn-label').value = 'Docs';
  x.element('conn-endpoint').value = 'https://mcp.example.com/mcp';
  x.element('conn-token').value = 'new';
  await x.save();
  assert.deepEqual(x.saved, [{ id: 'mcp_server_docs', kind: 'mcp_server', label: 'Docs', endpoint: 'https://mcp.example.com/mcp', auth_token: 'new', enabled: true, sensitive: false }]);
});

test('a connector that was saved switched off says so and is used once saved again', async () => {
  const one = { id: 'mcp_server_docs', kind: 'mcp_server', label: 'Docs', endpoint: 'https://mcp.example.com/mcp', auth_token: '***', sensitive: false, description: 'Our docs' };
  const x = await open([{ ...one, enabled: false }, { ...one, id: 'mcp_server_b', enabled: true }]);
  assert.match(x.rows[0], /token saved · Not used by hunts until you save it again</);
  assert.match(x.rows[1], /token saved · Used by hunts</);
  x.edit('mcp_server_docs');
  await x.save();
  assert.deepEqual(x.saved, [{ ...one, auth_token: '', enabled: true }]);
});
