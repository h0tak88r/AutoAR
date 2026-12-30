const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const read = name => fs.readFileSync(path.join(uiDir, name), 'utf8');
const source = read('settings.js');

const node = { id: 3, label: 'one', user: 'root', host: '203.0.113.10', port: 22, enabled: true, running: 0, last_check_at: '2026-01-02T03:04:05Z' };

// The page with the given nodes; els holds what stands in the document.
async function open(nodes, confirm = true) {
  const els = { 'scan-nodes-panel': {}, 'scan-node-form': { hidden: true, querySelectorAll: () => Object.entries(els).filter(([id]) => id.startsWith('sn-')).map(([id, el]) => Object.assign(el, { id })) } };
  const calls = [], asked = [], toasts = [];
  const window = {
    state: { _me: { role: 'admin' } },
    showToast: (...t) => toasts.push(t),
    uiConfirm: async text => { asked.push(text); return confirm; },
    apiFetch: async () => ({ nodes }),
    apiPost: async (url, body) => { calls.push([url, body]); },
    apiDelete: async url => { calls.push([url]); },
  };
  let refresh = 0;
  const later = (fn, ms) => { if (ms > 1000) refresh++; else fn(); };
  const ctx = { window, document: { getElementById: id => els[id] || null, querySelectorAll: () => [] }, console, setTimeout: later, clearTimeout() {} };
  vm.runInNewContext(read('html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  await window.SettingsPage.checkScanNode(3);
  await new Promise(setImmediate);
  calls.length = 0;
  return { page: window.SettingsPage, html: els['scan-nodes-panel'].innerHTML, els, calls, asked, toasts, refresh: () => refresh };
}

test('a node says what it is doing', async () => {
  const says = async more => (await open([{ ...node, ...more }])).html.match(/st-chip[^>]*>([^<]*)</)[1];
  assert.equal(await says({}), 'Ready');
  assert.equal(await says({ enabled: false }), 'Off');
  assert.equal(await says({ now: 'checking' }), 'Checking…');
  assert.equal(await says({ now: 'downloading example/autoar:v1' }), 'Downloading AutoAR…');
  assert.equal(await says({ last_check_error: 'no route to host' }), 'Does not work');
  assert.equal(await says({ last_check_at: '' }), 'Not checked yet');
  assert.equal(await says({ running: 2 }), 'Running 2 scans');
});

test('it looks again by itself only while a node is busy', async () => {
  assert.equal((await open([node])).refresh(), 0);
  assert.equal((await open([{ ...node, now: 'checking' }])).refresh(), 1);
});

test('nothing a node says becomes markup or script', async () => {
  const { html } = await open([{ ...node, label: `');alert(1);('`, last_check_error: '<img src=x onerror=alert(1)>' }]);
  assert.ok(!html.includes('<img'));
  assert.ok(html.includes('&lt;img'));
  for (const call of html.match(/onclick="[^"]*"/g)) assert.match(call, /^onclick="window\.SettingsPage\.\w+\(3\)"$/);
});

test('a new node is sent with its key, and the form is empty and closed afterwards', async () => {
  const p = await open([]);
  assert.match(p.html, /scans run on this server/);
  const typed = { 'sn-label': ' two ', 'sn-host': 'node.example.com', 'sn-port': '2222', 'sn-user': '', 'sn-key': 'the key' };
  for (const [id, value] of Object.entries(typed)) p.els[id] = { value, defaultValue: id === 'sn-user' ? 'root' : '' };
  p.page.showScanNodeForm();
  assert.equal(p.els['scan-node-form'].hidden, false);
  await p.page.saveScanNode();
  assert.deepEqual(JSON.parse(JSON.stringify(p.calls)), [['/api/scan-nodes', { label: 'two', host: 'node.example.com', port: 2222, user: 'root', ssh_key: 'the key' }]]);
  assert.deepEqual([p.els['sn-key'].value, p.els['sn-user'].value], ['', 'root']);
  assert.equal(p.els['scan-node-form'].hidden, true);
});

test('a second node may use the key of the node added last', async () => {
  const p = await open([{ ...node, id: 9, label: 'newest', user: 'ubuntu' }, node]);
  for (const id of ['sn-label', 'sn-host', 'sn-port', 'sn-user', 'sn-key']) p.els[id] = { value: '', defaultValue: '' };
  p.page.showScanNodeForm();
  assert.equal(p.els['sn-key'].placeholder, 'Leave empty to use the key of "newest"');
  assert.equal(p.els['sn-user'].value, 'ubuntu');
  Object.assign(p.els['sn-label'], { value: 'two' });
  Object.assign(p.els['sn-host'], { value: '203.0.113.11' });
  await p.page.saveScanNode();
  assert.deepEqual(JSON.parse(JSON.stringify(p.calls)), [['/api/scan-nodes', { label: 'two', host: '203.0.113.11', port: 22, user: 'ubuntu', ssh_key: '' }]]);

  const first = await open([]);
  for (const [id, value] of Object.entries({ 'sn-label': 'one', 'sn-host': 'h', 'sn-port': '', 'sn-user': '', 'sn-key': '' })) first.els[id] = { value, defaultValue: '' };
  await first.page.saveScanNode();
  assert.equal(first.calls.length, 0);
  assert.match(first.toasts[0].join(' '), /first node needs an SSH key/);
});

test('a node says how many full scans it runs at once, and that can be changed', async () => {
  const p = await open([{ ...node, full_scans: 4, label: '"><img src=x>' }]);
  assert.match(p.html, /<option value="4" selected>4 full scans at once</);
  assert.equal(p.html.match(/ selected/g).length, 1);
  assert.ok(!p.html.includes('<img'));
  await p.page.setScanNodeFullScans(3, '2');
  assert.deepEqual(JSON.parse(JSON.stringify(p.calls)), [['/api/scan-nodes/3/full-scans', { full_scans: 2 }]]);
});

test('switching off or removing the last node says that scans run here again', async () => {
  let p = await open([node, { ...node, id: 4, enabled: false }], false);
  await p.page.toggleScanNode(3);
  await p.page.deleteScanNode(3);
  assert.equal(p.calls.length, 0);
  assert.equal(p.asked.length, 2);
  for (const text of p.asked) assert.match(text, /on this server again/);

  p = await open([node, { ...node, id: 4 }]);
  await p.page.toggleScanNode(3);
  await p.page.deleteScanNode(3);
  assert.equal(p.asked.length, 1);
  assert.match(p.asked[0], /other nodes/);
  assert.deepEqual(p.calls.map(c => c[0]), ['/api/scan-nodes/3/toggle', '/api/scan-nodes/3']);
});

test('Claude plans and Anthropic keys do not put a label into script either', () => {
  assert.doesNotMatch(source, /delete(ClaudePlan|AnthropicKey)\([^)]*label/);
});
