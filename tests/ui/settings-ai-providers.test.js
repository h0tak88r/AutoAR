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

async function renderPanel(data = providers) {
  const element = () => ({ innerHTML: '', querySelectorAll: () => [], querySelector: () => null });
  const host = { ...element(), appendChild: (child) => { host.innerHTML += child.innerHTML; } };
  const window = {
    state: {},
    showToast: () => {},
    apiFetch: async (url) => (url === '/api/ai/providers' ? data : null),
  };
  const document = {
    getElementById: (id) => (id === 'ai-providers-panel' ? host : null),
    querySelectorAll: () => [],
    createElement: element,
  };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  await window.SettingsPage.loadAIProviders();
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
  assert.match(source, /if \(res && res\.ok\) \{\s*document\.getElementById\(`ai-out-\$\{id\}`\)\?\.remove\(\)/);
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
