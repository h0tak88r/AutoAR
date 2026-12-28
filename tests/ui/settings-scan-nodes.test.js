const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const src = fs.readFileSync(path.join(__dirname, '../../internal/api/ui/pages/settings.js'), 'utf8');

test('scan-nodes panel exists in settings markup', () => {
  assert.ok(src.includes('id="scan-nodes-panel"'), 'scan-nodes-panel container');
});

test('scan node form has all required fields', () => {
  assert.ok(src.includes('id="sn-label"'), 'label input');
  assert.ok(src.includes('id="sn-host"'), 'host input');
  assert.ok(src.includes('id="sn-port"'), 'port input');
  assert.ok(src.includes('id="sn-user"'), 'user input');
  assert.ok(src.includes('id="sn-key"'), 'key textarea');
});

test('scan node functions are exposed on SettingsPage', () => {
  const obj = src.match(/window\.SettingsPage\s*=\s*\{([\s\S]*?)\};/);
  assert.ok(obj, 'SettingsPage object');
  assert.ok(obj[1].includes('showScanNodeForm'), 'showScanNodeForm');
  assert.ok(obj[1].includes('saveScanNode'), 'saveScanNode');
  assert.ok(obj[1].includes('toggleScanNode'), 'toggleScanNode');
  assert.ok(obj[1].includes('deleteScanNode'), 'deleteScanNode');
  assert.ok(obj[1].includes('checkScanNode'), 'checkScanNode');
});

test('loadScanNodes is called on page load', () => {
  assert.ok(src.includes('loadScanNodes()'), 'loadScanNodes call');
});

test('scan nodes group label is correct', () => {
  assert.ok(src.includes("'Scan Nodes'"), 'group title');
  assert.ok(src.includes('Remote VPSes that run nuclei'), 'group description');
});

test('scan node API endpoints are correct', () => {
  assert.ok(src.includes("'/api/scan-nodes'"), 'list/add endpoint');
  assert.ok(src.includes('/api/scan-nodes/${id}/toggle'), 'toggle endpoint');
  assert.ok(src.includes('/api/scan-nodes/${id}/check'), 'check endpoint');
});
