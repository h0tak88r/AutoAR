// Settings → AI Providers: Claude Code (the admin's own plan) gets a token row
// but is never offered as the active provider or a fallback.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');

const providers = {
  active: 'deepseek',
  available: true,
  fallback: 'openrouter',
  hunt_models: [
    { field: 'hunt_planner_model', model: 'claude-opus-5-6', default_model: 'claude-opus-5-6' },
    { field: 'hunt_worker_model', model: 'my"model', default_model: 'deepseek-v4.1-flash' },
    { field: 'hunt_planner_max_calls', model: '50', default_model: '200' },
    { field: 'made_up', model: 'x', default_model: 'x' },
  ],
  providers: [
    { id: 'deepseek', name: 'DeepSeek', key_set: true, model: 'deepseek-chat', default_model: 'deepseek-chat', active: true, default_choice: true },
    { id: 'openrouter', name: 'OpenRouter', key_set: true, model: 'm', default_model: 'm', fallback: true,
      hunt_outage: { kind: 'credit', reason: 'HTTP 402: "empty" <b>', until: '2020-01-01T00:00:00Z' } },
    { id: 'claudecode', name: 'Claude Code (your plan, admin only)', key_set: false, model: 'opus', default_model: 'opus',
      key_url: 'https://code.claude.com/docs/en/authentication#generate-a-long-lived-token', admin_only: true },
  ],
};

// answer is what a click on a Test button gets; the panel then returns the toast.
async function renderPanel(data = providers, answer) {
  const element = () => ({ innerHTML: '', querySelectorAll: () => [], querySelector: () => null });
  let press, toast, badge = true;
  const button = { dataset: { aiTest: 'openrouter' }, addEventListener: (_, fn) => { press = fn; } };
  const host = { ...element(), appendChild: (child) => { host.innerHTML += child.innerHTML; } };
  const window = {
    state: {},
    showToast: (...args) => { toast = args; },
    apiFetch: async (url) => (url === '/api/ai/providers' ? data : null),
    apiPost: async () => answer,
  };
  const document = {
    getElementById: (id) => (id === 'ai-providers-panel' ? host : id === 'ai-out-openrouter' ? { remove: () => { badge = false; } } : null),
    querySelectorAll: () => [],
    createElement: element,
  };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  if (answer) host.querySelectorAll = (sel) => (sel === '[data-ai-test]' ? [button] : []);
  await window.SettingsPage.loadAIProviders();
  if (answer) {
    await press();
    return { toast: toast.join(' | '), badge };
  }
  return host.innerHTML;
}

test('Claude Code is never offered as the active provider or a fallback', async () => {
  const html = await renderPanel();
  const select = html.match(/<select id="ai-provider-select"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(select, 'active-provider select rendered');
  assert.match(select[1], /value="deepseek"/);
  assert.doesNotMatch(select[1], /claudecode/);
  const ids = html.match(/IDs: ([\s\S]*?)<\/span>/);
  assert.ok(ids, 'fallback ID hint rendered');
  assert.doesNotMatch(ids[1], /claudecode/);
});

test('a provider that hunts leave alone says why, until a test succeeds', async () => {
  const html = await renderPanel();
  const tags = html.match(/<span [^>]*id="ai-out-[^>]*>[^<]*<\/span>/g) || [];
  assert.equal(tags.length, 1);
  assert.match(tags[0], /id="ai-out-openrouter" title="HTTP 402: &quot;empty&quot; &lt;b&gt;\. Hunts try it again with the next call, or at once after a successful Test\.">no credit</);
});

test('Test says apart whether the hunts can use the provider: they have their own model', async () => {
  const result = { name: 'OpenRouter', model: 'free', latency_ms: 5, reply: 'pong' };
  const works = { ok: true, model: 'flash' }, empty = { ok: false, model: 'flash', error: 'no credit' };
  const used = { ok: false, error: 'used up.', result };
  for (const [answer, toast, badge] of [
    [{ ok: true, result }, 'success | OpenRouter works | free replied in 5 ms: "pong".', false],
    [{ ok: true, result, hunts: works }, 'success | OpenRouter works | free replied in 5 ms: "pong". Hunts use flash: it replied.', false],
    [{ ok: true, result, hunts: empty }, 'warning | OpenRouter works, but not for the hunts | free replied in 5 ms: "pong". Hunts use flash: no credit.', true],
    [{ ...used, hunts: works }, 'warning | OpenRouter works for the hunts only | used up. Hunts use flash: it replied.', false],
    [{ ...used, hunts: empty }, 'error | OpenRouter failed | used up. Hunts use flash: no credit.', true],
    [used, 'error | OpenRouter failed | used up.', true],
  ]) assert.deepEqual(await renderPanel(providers, answer), { toast, badge });
});

test('the Claude Code row takes a setup-token token and says it is admin only', async () => {
  const html = await renderPanel();
  assert.match(html, /id="ai-key-claudecode"[^>]*placeholder="claude setup-token"/);
  assert.match(html, />admin only<\/span>/);
  assert.match(html, />get token<\/a>/);
  assert.match(html, /Members, MCP and background jobs never use it/);
  assert.match(source, /claudecode: 'claude_code_token'/);
  assert.match(source, /claudecode: 'claude_code_model'/);
});

test('several keys: which is in use, why one rests, and a button to remove each', async () => {
  const row = { id: 'commandcode', name: 'Command Code', key_set: true, model: 'm', default_model: 'm', keys: [
    { n: 1, mask: '••••aaaa', in_use: false, rest: { kind: 'credit', reason: 'HTTP 402 <b>', until: '2099-01-01T10:20:00Z' } },
    { n: 2, mask: '••••bbbb', in_use: true },
    { n: 3, mask: '••••cccc', in_use: false },
  ] };
  const html = await renderPanel({ ...providers, providers: [row] });
  assert.match(html, /title="HTTP 402 &lt;b&gt;">1\. ••••aaaa <em>no credit until [^<]+<\/em>/);
  assert.match(html, />2\. ••••bbbb <em>in use<\/em>/);
  assert.match(html, />3\. ••••cccc<button/);
  assert.equal((html.match(/data-ai-remove-key="commandcode"/g) || []).length, 3);
  assert.match(html, /placeholder="Add another key"/);
  const one = await renderPanel({ ...providers, providers: [{ ...row, keys: [{ n: 1, mask: '••••aaaa', in_use: true }] }] });
  assert.match(one, />••••aaaa<button/, 'a single key has no number and no state');
});

test('Test says which of several keys does not work', async () => {
  const result = { name: 'OpenRouter', model: 'free', latency_ms: 5, reply: 'pong' };
  const keys = [{ n: 1, ok: false, error: 'no credit' }, { n: 2, ok: true }];
  assert.equal((await renderPanel(providers, { ok: true, result, keys })).toast,
    'warning | OpenRouter works | 1 of 2 keys work. free replied in 5 ms: "pong". Key 1: no credit.');
  assert.equal((await renderPanel(providers, { ok: false, result, error: 'no credit', keys: [keys[0], { n: 2, ok: false, error: 'refused' }] })).toast,
    'error | OpenRouter failed | 0 of 2 keys work. Key 1: no credit. Key 2: refused.');
});

test('the hunt models show the default as a placeholder and a changed one as text', async () => {
  const html = await renderPanel();
  assert.match(html, /id="ai-hunt_planner_model"[^>]*value="" placeholder="claude-opus-5-6"/);
  assert.match(html, /id="ai-hunt_worker_model"[^>]*value="my&quot;model" placeholder="deepseek-v4.1-flash"/);
  assert.match(html, /id="ai-hunt_planner_max_calls" aria-label="Planning calls per hunt" value="50" placeholder="200"/);
  assert.doesNotMatch(html, /made_up/);
  assert.equal((html.match(/data-hunt-model=/g) || []).length, 3);
  assert.match(html, /id="ai-hunt-opencode-go" aria-label="Use my OpenCode Go plan" >/);
  assert.match(await renderPanel({ ...providers, hunt_opencode_go: true }), /id="ai-hunt-opencode-go"[^>]* checked>/);
});

test('the unsaved-changes bar goes away once a hunt model is saved', async () => {
  const bar = { hidden: false, querySelector: () => null };
  const save = { dataset: { huntModel: 'hunt_worker_model' }, addEventListener: (_, fn) => { save.click = fn; } };
  const element = (found) => ({ innerHTML: '', querySelectorAll: () => found, querySelector: () => null, appendChild: () => {} });
  const elements = { 'settings-dirty-bar': bar, 'settings-container': element([]), 'ai-providers-panel': element([]), 'ai-hunt_worker_model': { value: 'm' } };
  const document = { getElementById: (id) => elements[id] || null, querySelectorAll: () => [], createElement: () => element([save]) };
  const window = { state: {}, showToast: () => {}, apiPost: async () => ({}), apiFetch: async () => providers };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  await window.SettingsPage.loadAIProviders();
  await save.click();
  assert.equal(bar.hidden, true);
});
