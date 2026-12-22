// Settings → AI Providers: Claude Code (the admin's own plan) and the Anthropic
// API (the admin's own key) get a row but are never offered as the active
// provider or a fallback.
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
    { id: 'openrouter', name: 'OpenRouter', key_set: true, model: 'm', default_model: 'm', fallback: true },
    { id: 'anthropic', name: 'Anthropic API', key_set: true, model: 'claude-opus-5-6', default_model: 'claude-opus-5-5',
      key_url: 'https://platform.claude.com/keys/api-keys', lists_models: true, admin_only: true },
    { id: 'claudecode', name: 'Claude Code (your plan, admin only)', key_set: false, model: 'opus', default_model: 'opus',
      key_url: 'https://code.claude.com/docs/en/authentication#generate-a-long-lived-token', admin_only: true },
  ],
};

async function renderPanel() {
  const element = () => ({ innerHTML: '', querySelectorAll: () => [], querySelector: () => null });
  const host = { ...element(), appendChild: (child) => { host.innerHTML += child.innerHTML; } };
  const window = {
    state: {},
    showToast: () => {},
    apiFetch: async (url) => (url === '/api/ai/providers' ? providers : null),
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

test('admin-only providers are never offered as the active provider or a fallback', async () => {
  const html = await renderPanel();
  const select = html.match(/<select id="ai-provider-select"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(select, 'active-provider select rendered');
  assert.match(select[1], /value="deepseek"/);
  assert.doesNotMatch(select[1], /claudecode|anthropic/);
  const ids = html.match(/IDs: ([\s\S]*?)<\/span>/);
  assert.ok(ids, 'fallback ID hint rendered');
  assert.doesNotMatch(ids[1], /claudecode|anthropic/);
});

test('the Claude Code row takes a setup-token token and says it is admin only', async () => {
  const html = await renderPanel();
  assert.match(html, /id="ai-key-claudecode"[^>]*placeholder="claude setup-token"/);
  assert.match(html, />admin only<\/span>/);
  assert.match(html, />get token<\/a>/);
  assert.match(html, /Members, MCP and background jobs never use them/);
  assert.match(source, /claudecode: 'claude_code_token'/);
  assert.match(source, /claudecode: 'claude_code_model'/);
});

test('the Anthropic API row takes a Console key and a model, and says how plan credits pay for it', async () => {
  const html = await renderPanel();
  const row = html.split('<div class="ai-prov-row">').find((r) => r.includes('ai-key-anthropic'));
  assert.ok(row, 'Anthropic API row rendered');
  assert.match(row, />admin only<\/span>/);
  assert.match(row, /href="https:\/\/platform\.claude\.com\/keys\/api-keys"[^>]*>get key<\/a>/);
  assert.match(row, /id="ai-key-anthropic" value="" [^>]*placeholder="•••• saved"/);
  assert.match(row, /value="claude-opus-5-6" placeholder="claude-opus-5-5"/);
  assert.match(row, /data-ai-load-models="anthropic"/);
  assert.match(html, /credits of a Claude Max, Ultra or Team plan can pay for it/);
  assert.match(html, /link the Console organization that issued this key/);
  assert.match(html, /<em>Scope<\/em> to one workspace, not the whole organization/);
  assert.match(source, /anthropic: 'anthropic_key'/);
  assert.match(source, /anthropic: 'anthropic_model'/);
  assert.match(source, /'ai-key-anthropic': 'ANTHROPIC_API_KEY'/);
});

test('the hunt models show the default as a placeholder and a changed one as text', async () => {
  const html = await renderPanel();
  assert.match(html, /id="ai-hunt_planner_model"[^>]*value="" placeholder="claude-opus-5-6"/);
  assert.match(html, /id="ai-hunt_worker_model"[^>]*value="my&quot;model" placeholder="deepseek-v4.1-flash"/);
  assert.match(html, /id="ai-hunt_planner_max_calls" aria-label="Planning calls per hunt" value="50" placeholder="200"/);
  assert.doesNotMatch(html, /made_up/);
  assert.equal((html.match(/data-hunt-model=/g) || []).length, 3);
});
