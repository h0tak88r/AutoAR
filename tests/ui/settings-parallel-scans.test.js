// Settings → Scans & Timeouts: the Parallel scans field is sent with the
// timeouts and refused outside 1..50.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');

function load(values) {
  const inputs = {};
  for (const [id, value] of Object.entries(values)) inputs[id] = { value: String(value) };
  const sent = [];
  const toasts = [];
  const window = {
    state: {},
    showToast: (type, title, msg) => toasts.push({ type, title, msg }),
    apiFetch: async () => ({}),
    buildAuthHeaders: async (h) => h,
  };
  const document = {
    getElementById: (id) => inputs[id] || null,
    querySelectorAll: () => [],
  };
  const fetch = async (url, opts) => { sent.push({ url, body: JSON.parse(opts.body) }); return { ok: true }; };
  const ctx = { window, document, console, setTimeout, clearTimeout, fetch };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  return { window, sent, toasts };
}

const timeouts = {
  'timeout-scan-ceiling-input': 24, 'timeout-pipeline-input': 24, 'timeout-zerodays-input': 600,
  'timeout-nuclei-input': 1200, 'timeout-backup-input': 600, 'timeout-misconfig-input': 600,
  'timeout-katana-input': 600, 'timeout-xss-input': 600, 'nuclei-threads-input': 150,
};

test('Parallel scans is saved with the timeouts', async () => {
  const { window, sent, toasts } = load({ ...timeouts, 'parallel-scans-input': 10 });
  await window.SettingsPage.saveTimeoutSettings();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].url, '/api/settings');
  assert.equal(sent[0].body.max_concurrent_scans, 10);
  assert.equal(sent[0].body.timeout_nuclei, 1200);
  assert.match(toasts[0].msg, /Parallel scans 10/);
});

for (const bad of [0, 51, 2.5, '']) {
  test(`Parallel scans ${JSON.stringify(bad)} is refused`, async () => {
    const { window, sent, toasts } = load({ ...timeouts, 'parallel-scans-input': bad });
    await window.SettingsPage.saveTimeoutSettings();
    assert.equal(sent.length, 0);
    assert.equal(toasts[0].type, 'error');
  });
}

test('the field shows the live limit, 1 to 50', () => {
  assert.match(source, /number\('parallel-scans-input', 'Parallel scans', cfg\.max_concurrent_scans \?\? 8, '1 to 50', 'min="1" max="50" step="1"'\)/);
});
