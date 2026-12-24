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
const usageSource = fs.readFileSync(path.join(uiDir, 'ai-usage.js'), 'utf8');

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
    { id: 'claudecode', name: 'Claude Code (your plan)', key_set: false, model: 'opus', default_model: 'opus',
      key_url: 'https://code.claude.com/docs/en/authentication#generate-a-long-lived-token', admin_only: true },
  ],
};

// answer is what a click on a Test button gets; the panel then returns the toast.
// quota(provider id) is what the provider says is left; its boxes come back in shown.
async function renderPanel(data = providers, answer, quota, shown = {}) {
  const element = () => ({ innerHTML: '', querySelectorAll: () => [], querySelector: () => null });
  let press, toast, badge = true;
  const button = { dataset: { aiTest: 'openrouter' }, addEventListener: (_, fn) => { press = fn; } };
  const host = { ...element(), appendChild: (child) => { host.innerHTML += child.innerHTML; } };
  const window = {
    state: {},
    showToast: (...args) => { toast = args; },
    addEventListener: () => {},
    apiFetch: async (url) => {
      const id = (url.match(/^\/api\/ai\/quota\?provider=([\w-]+)&tz=-?\d+$/) || [])[1];
      if (id && quota) (shown.asked ||= []).push(id);
      return url === '/api/ai/providers' ? data : url === '/api/ai/free' ? shown.free : id && quota ? quota(id) : null;
    },
    apiPost: async () => answer,
  };
  const document = {
    getElementById: (id) => (id === 'ai-providers-panel' ? host : id === 'ai-out-openrouter' ? { remove: () => { badge = false; } }
      : id === 'ai-free-list' ? { set innerHTML(html) { shown.list = html; } } : id === 'ai-free-now' ? { set textContent(text) { shown.now = text; } }
      : id.startsWith('ai-quota-') ? { set innerHTML(html) { shown[id.slice(9)] = html; } } : null),
    querySelectorAll: () => [],
    createElement: element,
  };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  vm.runInNewContext(usageSource, ctx);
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

// What a line of quotas shows, each with its hint: "58 (Week / 58% used)".
const hints = (html) => [...html.matchAll(/<span class="ai-hint ([^"]*)"[^>]*data-hint="([^"]*)">([\s\S]*?)<\/span>/g)]
  .map(([, cls, hint, inner]) => `${inner.split(/<[^>]+>/).join('')} (${hint.split('\n').join(' / ')})${/is-(out|low|used)/.test(cls) ? ` ${cls.match(/is-(?:out|low|used)/)[0]}` : ''}`);

test('each key shows circles for its limits; what they are is in the hint', async () => {
  const later = Math.floor(Date.now() / 1000) + 40 * 86400, at = Math.floor(Date.now() / 1000);
  const answers = {
    deepseek: { keys: [{ n: 1, mask: '••••aaaa', in_use: true, at, parts: [{ name: 'Balance', text: '$9.87 left', note: 'Topped up "$9.87"' }] }] },
    openrouter: { keys: [
      { n: 1, mask: '••••aaaa', in_use: false, at, plan: 'pro', rest: { kind: 'limit', until: '2099-01-01T10:20:00Z' }, parts: [{ name: '5 hours', used: 100, out: true, resets_at: later }, { name: 'Week', used: 81.6, text: '$1.84 of $10.00 left' }, { name: 'Month', used: 0 }] },
      { n: 2, mask: '••••bbbb', in_use: true, error: 'HTTP 401 <b>' },
      { n: 3, mask: '••••cccc', in_use: false, none: true },
    ], today: { calls: 0 } },
  };
  const shown = {};
  const html = await renderPanel(providers, undefined, (id) => answers[id], shown);
  await new Promise(setImmediate);
  assert.deepEqual([...shown.asked], ['deepseek', 'openrouter'], 'one without a key is not asked');
  assert.match(html, /data-ai-quota="1">Refresh</);
  assert.deepEqual(hints(shown.deepseek), ['$9.87 (Balance / $9.87 left / Topped up &quot;$9.87&quot;)'], 'one key needs no name');
  const got = hints(shown.openrouter);
  assert.match(got[0], /^••••aaaa \(Key 1 \/ limit reached until [^)]+\) is-low$/);
  assert.match(got[1], /^100 \(5 hours \/ 100% used \/ Resets \w+ \d+ \/ Plan pro\) is-out$/);
  assert.deepEqual(got.slice(2), [
    '82 (Week / 82% used / $1.84 of $10.00 left / Plan pro) is-low',
    '0 (Month / 0% used / Plan pro)',
    '••••bbbb (Key 2 / In use now) is-used',
    '! (Quota not read / HTTP 401 &lt;b&gt;) is-out',
    '••••cccc (Key 3 / Next when the one in use fails)',
    '– (It does not tell what is left / AutoAR used today: nothing)',
  ]);
  assert.match(shown.openrouter, /stroke-dasharray="81.6 100"/);
  assert.match(shown.openrouter, /tabindex="0" role="img" aria-label="Week, 82% used, \$1\.84 of \$10\.00 left, Plan pro"/, 'the hint is read out and opens by touch');
});

test('a provider that does not tell its quota says what AutoAR used, and Claude waits for an answer', async () => {
  const one = (id, admin) => ({ id, name: id, key_set: true, model: 'm', default_model: 'm', admin_only: admin });
  const answers = {
    gemini: { keys: [{ n: 1, none: true }], today: { calls: 12, prompt_tokens: 1200000, completion_tokens: 300000, cost_usd: 0.25 } },
    claudecode: { keys: [{ n: 1, waiting: true }] },
    zai: { keys: [{ n: 1, at: 1792195200, parts: [{ name: 'Week', used: 10 }] }] },
  };
  const shown = {};
  await renderPanel({ ...providers, providers: Object.keys(answers).map((id) => one(id, id === 'claudecode')) }, undefined, (id) => answers[id], shown);
  await new Promise(setImmediate);
  assert.deepEqual(hints(shown.gemini), ['– (It does not tell what is left / AutoAR used today: 12 calls, 1.5M tokens, $0.250)']);
  assert.deepEqual(hints(shown.claudecode), ['– (Quota comes with the next answer / Test asks for one)']);
  assert.match(hints(shown.zai)[0], /^10 \(Week \/ 10% used \/ As of [^)]+\)$/, 'an old number says how old it is');
});

test('every provider has a + for one more key; Claude Code has one token', async () => {
  const add = (html) => [...html.matchAll(/title="([^"]*)" aria-label="[^"]*" data-ai-add="([^"]*)"/g)].map((m) => `${m[2]}: ${m[1]}`);
  assert.deepEqual(add(await renderPanel()), ['deepseek: Add another API key', 'openrouter: Add another API key', 'claudecode: Add the token']);
  const set = providers.providers.map((p) => ({ ...p, key_set: p.admin_only }));
  assert.deepEqual(add(await renderPanel({ ...providers, providers: set })), ['deepseek: Add an API key', 'openrouter: Add an API key']);
});

const freeProvider = { id: 'free', name: 'Free models', key_set: true, model: 'free models', default_model: '', free: true };
const withFree = (more) => ({ ...providers, providers: [...providers.providers, { ...freeProvider, ...more }] });
const freeModel = (provider_name, model, more) => ({ provider: 'x', provider_name, model, trains: false, in_use: false, ...more });

test('free models are one choice for the active provider, without a key of their own', async () => {
  const html = await renderPanel(withFree({ active: true }), null, null, { free: { training: false, models: [] } });
  const select = html.match(/<select id="ai-provider-select"[^>]*>([\s\S]*?)<\/select>/)[1];
  assert.match(select, /value="free" selected>Free models</);
  assert.match(html, /data-ai-test="free"/);
  assert.doesNotMatch(html, /data-ai-add="free"|ai-key-free|ai-model-free/);
  const none = await renderPanel(withFree({ key_set: false }));
  assert.match(none, /value="free" >Free models \(no key\)</);
  assert.match(none, /Needs a key of OpenCode, Command Code or OpenRouter\./);
  assert.doesNotMatch(none, /data-ai-test="free"/);
});

test('the free models show which one is next, why others rest, and which ones train', async () => {
  const models = [
    freeModel('OpenCode Zen', 'private-free', { rest: { kind: 'limit', reason: 'HTTP 429: "limit" <b>', until: '2030-01-01T10:00:00Z' } }),
    freeModel('OpenRouter', 'next:free', { in_use: true }),
    freeModel('OpenCode Go', 'beam-contributor', { trains: true }),
  ];
  const shown = { free: { training: false, models } };
  await renderPanel(withFree(), null, null, shown);
  assert.equal(shown.now, 'Now next:free, then the next one when it fails.');
  assert.match(shown.list, /is-low"[^>]*data-hint="At its limit, tried again at [^"]*HTTP 429: &quot;limit&quot; &lt;b&gt;"[^>]*>private-free</);
  assert.match(shown.list, /is-used"[^>]*data-hint="In use now"[^>]*>next:free</);
  assert.doesNotMatch(shown.list, /beam-contributor/);
  assert.match(shown.list, /id="ai-free-training" >[\s\S]*<b>1 more<\/b>/);

  shown.free = { training: true, models };
  await renderPanel(withFree(), null, null, shown);
  assert.match(shown.list, /data-hint="Ready\nTrains on what you send"[^>]*>beam-contributor</);
  assert.match(shown.list, /id="ai-free-training" checked>/);
  assert.doesNotMatch(shown.list, /more<\/b>/);

  shown.free = { training: false, models: [models[2]] };
  await renderPanel(withFree(), null, null, shown);
  assert.equal(shown.now, 'None that keeps your data private.');
});
