// Settings, AI Providers: the API keys and the plans for Claude are lists inside their two
// rows. Everybody adds their own, each with a label.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = (name) => fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/pages', name), 'utf8');
const EVIL = '"><img src=x onerror=alert(1)>';
const provider = (id, name, more) => ({ id, name, key_set: true, model: 'm', default_model: 'm', key_url: 'https://example.com/keys', ...more });

async function open({ keys = [], plans = [], main = false, role = 'member', refuse } = {}) {
  const parts = {}, calls = [], toasts = [];
  let html = '';
  const stub = (id) => (parts[id] ||= { id, value: '', innerHTML: '', querySelectorAll: () => [], querySelector: () => null });
  const host = { querySelectorAll: () => [], querySelector: () => null, appendChild(el) { html += el.innerHTML; } };
  Object.defineProperty(host, 'innerHTML', { get: () => html, set: (v) => { html = v; } });
  const send = (method) => async (url, body) => {
    calls.push([`${method} ${url}`, body]);
    if (refuse) throw new Error(refuse);
    return {};
  };
  const window = {
    state: { _me: { role } }, addEventListener() {}, uiIcon: () => '', isAdminUser: () => role === 'admin',
    showToast: (kind, title, text) => toasts.push(`${kind} | ${title} | ${text}`), uiConfirm: async (text) => { calls.push(['asked', text]); return true; },
    apiFetch: async (url) => ({ '/api/anthropic-keys': { keys }, '/api/claude-plans': { plans },
      '/api/ai/providers': { active: 'deepseek', available: true, fallback: '', hunt_models: [],
        providers: [provider('deepseek', 'DeepSeek'), provider('anthropic', 'Claude API'), provider('claudecode', 'Claude plans', { admin_only: true, keys: main ? [{ n: 1, mask: '••••aaaa' }] : [] })] } })[url] ?? null,
    apiPost: send('POST'), apiDelete: send('DELETE'),
  };
  const document = { getElementById: (id) => (id === 'ai-providers-panel' ? host : html.includes(`id="${id}"`) ? stub(id) : null), querySelectorAll: () => [], createElement: () => stub('new') };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(read('html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(read('ai-usage.js'), ctx);
  vm.runInNewContext(read('settings.js'), ctx);
  const settle = async () => { for (let i = 0; i < 5; i++) await new Promise(setImmediate); };
  await window.SettingsPage.loadAIProviders();
  await settle();
  return { page: window.SettingsPage, calls, toasts, parts, settle, html: () => html, list: (id) => parts[`ai-accounts-${id}`].innerHTML };
}

test('both are rows of AI Providers with their list inside, and no entries of the menu', async () => {
  const x = await open({ keys: [{ id: 3, label: `credits${EVIL}`, owner: 'mia', enabled: true }], plans: [{ id: 5, label: 'team plan', owner: 'ann', enabled: false }] });
  const names = [...x.html().matchAll(/<div class="st-name">([^<]*)/g)].map((m) => m[1].trim());
  assert.ok(names.includes('Claude API') && names.includes('Claude plans'), names.join());
  assert.match(x.list('anthropic'), /credits&quot;&gt;&lt;img[^]*mia[^]*On[^]*Turn off[^]*Remove/);
  assert.match(x.list('claudecode'), /team plan[^]*ann[^]*Off[^]*Turn on[^]*Remove/);
  assert.doesNotMatch(x.list('anthropic') + x.list('claudecode'), /<img/);
  assert.doesNotMatch(read('settings.js'), /navBtn\('(anthropic|claude)/);
  for (const id of ['anthropic', 'claudecode']) assert.match(x.html(), new RegExp(`<input type="password"[^>]*id="ai-key-${id}"`));
  assert.match((await open()).list('anthropic'), /No key in the list yet\./);
});

test('adding sends the label and the key, and keeps neither in the page', async () => {
  for (const [id, sent] of [['anthropic', ['POST /api/anthropic-keys', { label: 'mine', key: 'typed' }]], ['claudecode', ['POST /api/claude-plans', { label: 'mine', token: 'typed' }]]]) {
    const x = await open();
    await x.page.addClaudeAccount(id);
    assert.deepEqual([x.calls, x.toasts.length], [[], 1], 'nothing typed, nothing sent');
    for (const [field, text] of [['label', ' mine '], ['key', ' typed ']]) x.page.loadAIProviders && (x.parts[`ai-${field}-${id}`].value = text);
    await x.page.addClaudeAccount(id);
    assert.deepEqual(JSON.parse(JSON.stringify(x.calls)), [sent]);
    assert.deepEqual([x.parts[`ai-label-${id}`].value, x.parts[`ai-key-${id}`].value], ['', '']);
    assert.match(x.toasts.at(-1), /^success \| Added/);
  }
  const no = await open({ refuse: 'not a key' });
  await no.page.addClaudeAccount('anthropic');
  for (const field of ['label', 'key']) no.parts[`ai-${field}-anthropic`].value = 'x';
  await no.page.addClaudeAccount('anthropic');
  assert.equal(no.toasts.at(-1), 'error | Not added | not a key');
  assert.equal(no.parts['ai-key-anthropic'].value, 'x', 'what was refused can be corrected');
});

test('one is turned off, on and removed; removing asks first', async () => {
  const x = await open({ keys: [{ id: 3, label: 'credits', enabled: true }] });
  await x.page.switchClaudeAccount('anthropic', 3, false);
  await x.page.removeClaudeAccount('anthropic', 3);
  await x.page.switchClaudeAccount('claudecode', 5, true);
  assert.deepEqual(JSON.parse(JSON.stringify(x.calls)), [['POST /api/anthropic-keys/3/toggle', { enabled: false }], ['asked', 'Remove "credits"? AutoAR stops using it at once.'],
    ['DELETE /api/anthropic-keys/3', null], ['POST /api/claude-plans/5/toggle', { enabled: true }]]);
});

test('a token from before the list is shown as the main one', async () => {
  assert.doesNotMatch((await open()).html(), /ai-key-main/);
  assert.match((await open({ main: true })).html(), /Main token[^]*Claude is asked with the main token\./);
});
