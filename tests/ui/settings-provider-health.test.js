// Settings → Provider health quotes what a key vendor answered.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');

test('a source says in its own row why its key does not work', async () => {
  const el = { dataset: { keyWhy: 'WHOISXMLAPI_API_KEY' }, innerHTML: '' }, badge = { dataset: { keyHealth: 'WHOISXMLAPI_API_KEY' }, innerHTML: '' }, panel = { innerHTML: '' };
  const provider = { source: 'whoisxmlapi', envs: ['WHOISXMLAPI_API_KEY'], health: 'refused', why: 'No credits <left>', detail: 'live check: No credits <left>' };
  const window = { state: {}, apiFetch: async () => ({ providers: [provider] }) };
  const document = { getElementById: (id) => (id === 'provider-health' ? panel : null), querySelectorAll: (q) => ({ '[data-key-why]': [el], '[data-key-health]': [badge] }[q] || []) };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  for (const file of ['html-escape.js', 'settings.js']) vm.runInNewContext(fs.readFileSync(path.join(uiDir, file), 'utf8'), ctx);
  await window.SettingsPage.loadProviderHealth();
  assert.equal(el.innerHTML, 'No credits &lt;left&gt;');
  assert.match(badge.innerHTML, />refused</);
  assert.doesNotMatch(panel.innerHTML, /whoisxmlapi/); // said once
});

test('a new key is checked at once, and a removed one takes its verdict along', async () => {
  const input = { value: 'new-key', dataset: {} }, calls = [], toasts = [];
  let status = 'limited', cut;
  const reply = { 'POST /api/settings/subfinder-keys/check': () => ({ checks: [{ source: 'chaos', keys: status ? [{ key: '…-key', status }] : null, cut }] }) };
  const send = (method) => async (url, body) => { calls.push(`${method} ${url}${body && body.envs ? ' ' + body.envs : ''}`); return (reply[`${method} ${url}`] || (() => ({})))(); };
  const window = { state: {}, apiFetch: send('GET'), apiPost: send('POST'), showToast: (type, title) => toasts.push(`${type} ${title}`), uiConfirm: async () => true, buildAuthHeaders: async () => ({}) };
  const document = { getElementById: (id) => (/-keys-input$/.test(id) ? input : null), querySelectorAll: () => [], querySelector: () => null };
  const ctx = { window, document, console, setTimeout, clearTimeout, fetch: async () => ({ ok: true, json: async () => ({}) }) };
  for (const file of ['html-escape.js', 'settings.js']) vm.runInNewContext(fs.readFileSync(path.join(uiDir, file), 'utf8'), ctx);
  const settle = async () => { for (let i = 0; i < 20; i++) await null; };
  for (const [save, clear, env] of [['savePDKeys', 'clearPDKeys', 'CHAOS_API_KEY'], ['saveShodanKeys', 'clearShodanKeys', 'SHODAN_API_KEYS']]) {
    calls.length = 0; input.value = 'new-key';
    await window.SettingsPage[save](); await settle();
    assert.ok(calls.includes('POST /api/settings/subfinder-keys/check ' + env), calls.join('\n'));
    calls.length = 0;
    await window.SettingsPage[clear](); await settle();
    assert.ok(calls.some((c) => /^GET .*health/.test(c)) && !calls.some((c) => /check/.test(c)), calls.join('\n'));
  }
  assert.ok(toasts.includes('warning Key check'), toasts.join('\n'));
  for (status of ['failed', 'valid']) { await window.SettingsPage.checkSubfinderEnvs([]); }
  assert.deepEqual(toasts.slice(-2), ['error Key check', 'success Key check']);
  [status, cut] = ['', true];
  await window.SettingsPage.checkSubfinderEnvs([]);
  assert.equal(toasts.at(-1), 'warning Key check', 'a check that did not finish is no success');
});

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
