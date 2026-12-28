const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const src = fs.readFileSync(path.join(__dirname, '../../internal/api/ui/pages/settings.js'), 'utf8');

// The two functions that draw a node, on their own.
function part(name) {
  const at = src.indexOf(` function ${name}(`);
  assert.ok(at > 0, name);
  return src.slice(at, src.indexOf('\n }\n', at) + 3);
}
const escValue = v => String(v).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const { scanNodeState, scanNodeRow } = new Function('escValue',
  `${part('scanNodeState')}\n${part('scanNodeRow')}\nreturn { scanNodeState, scanNodeRow };`)(escValue);

const node = { id: 3, label: 'one', user: 'root', host: '203.0.113.10', port: 22, enabled: true, running: 0, last_check_at: '2026-01-02T03:04:05Z' };

test('a node says what it is doing', () => {
  assert.deepEqual(scanNodeState(node), ['Ready', 'ok']);
  assert.equal(scanNodeState({ ...node, enabled: false })[0], 'Off');
  assert.equal(scanNodeState({ ...node, now: 'checking' })[0], 'Checking…');
  assert.equal(scanNodeState({ ...node, now: 'downloading example/autoar:v1' })[0], 'Downloading AutoAR…');
  assert.equal(scanNodeState({ ...node, last_check_error: 'no route to host' })[0], 'Does not work');
  assert.equal(scanNodeState({ ...node, last_check_at: '' })[0], 'Not checked yet');
  assert.equal(scanNodeState({ ...node, running: 2 })[0], 'Running 2 scans');
});

test('nothing a node says becomes markup or script', () => {
  const html = scanNodeRow({ ...node, label: `');alert(1);('`, last_check_error: '<img src=x onerror=alert(1)>' });
  assert.ok(!html.includes('<img'));
  for (const call of html.match(/onclick="[^"]*"/g)) assert.match(call, /^onclick="window\.SettingsPage\.\w+\(3\)"$/);
});

test('the page offers the form and calls the right addresses', () => {
  for (const id of ['sn-label', 'sn-host', 'sn-port', 'sn-user', 'sn-key', 'scan-nodes-panel']) assert.ok(src.includes(`id="${id}"`), id);
  const page = src.match(/window\.SettingsPage\s*=\s*\{([\s\S]*?)\};/)[1];
  for (const fn of ['showScanNodeForm', 'saveScanNode', 'toggleScanNode', 'deleteScanNode', 'checkScanNode']) assert.ok(page.includes(fn), fn);
  for (const url of ["'/api/scan-nodes'", '/api/scan-nodes/${id}/toggle', '/api/scan-nodes/${id}/check']) assert.ok(src.includes(url), url);
});
