// Settings → Provider health quotes what a key vendor answered.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');

test('the answer of a key vendor is shown as text', async () => {
  const panel = { innerHTML: '' };
  const provider = { source: 'fofa<b>', envs: ['FOFA_KEY'], health: 'failing', detail: 'live check: every key was rejected — 401: <img src=x onerror=alert(1)>' };
  const window = { state: {}, apiFetch: async () => ({ providers: [provider] }) };
  const document = { getElementById: (id) => (id === 'provider-health' ? panel : null), querySelectorAll: () => [] };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  for (const file of ['html-escape.js', 'settings.js']) vm.runInNewContext(fs.readFileSync(path.join(uiDir, file), 'utf8'), ctx);
  await window.SettingsPage.loadProviderHealth();
  assert.ok(panel.innerHTML.includes('<li><strong>fofa&lt;b&gt;</strong> — live check: every key was rejected — 401: &lt;img src=x onerror=alert(1)&gt;</li>'), panel.innerHTML);
});
