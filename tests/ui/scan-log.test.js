const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

function load() {
  const context = { console, window: {}, document: {}, setInterval, clearInterval };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/scan-log.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return context.window.ScanLog;
}

test('log lines are escaped and coloured by level', () => {
  const L = load();
  const html = L.cardHTML([
    { timestamp: '2026-12-16T12:00:00Z', level: 'info', message: '[OK] Found 4 live subdomains out of 9' },
    { level: 'warning', message: 'subfinder failed: <script>alert(1)</script>' },
    { level: 'error', message: '[ERROR] Nuclei scan failed' },
  ], false);
  assert.ok(!html.includes('<script>'), 'no raw script');
  assert.ok(html.includes('&lt;script&gt;'), 'message escaped');
  assert.ok(html.includes('scan-log-warn'), 'warning row');
  assert.ok(html.includes('scan-log-error'), 'error row');
  assert.ok(html.includes('3 lines · 1 warning · 1 error'), 'counts in the badge');
  assert.ok(html.includes('badge-failed'), 'errors colour the badge');
});

test('an empty log says why, live or finished', () => {
  const L = load();
  assert.ok(L.cardHTML([], true).includes('Waiting for the scan'));
  assert.ok(L.cardHTML([], false).includes('No log lines were saved'));
  assert.ok(L.cardHTML(null, false).includes('0 lines'));
});

test('levels and running states map as the card expects', () => {
  const L = load();
  assert.equal(L.levelOf({ level: 'warning' }), 'warn');
  assert.equal(L.levelOf({ level: 'panic' }), 'error');
  assert.equal(L.levelOf({ level: 'nonsense' }), 'info');
  assert.equal(L.isRunning({ status: 'running' }), true);
  assert.equal(L.isRunning({ Status: 'queued' }), true);
  assert.equal(L.isRunning({ status: 'completed' }), false);
});

test('the scan detail page loads and mounts the log card', () => {
  const html = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/index.html'), 'utf8');
  assert.ok(html.includes('/ui/pages/scan-log.js'));
  const detail = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages/scan-detail.js'), 'utf8');
  assert.ok(detail.includes('window.ScanLog.mount(scanId, scan, container)'));
});
