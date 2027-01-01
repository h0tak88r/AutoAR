// Settings as a whole: every setting has its field and its button in the section it belongs
// to, and what is typed is still there after another setting was saved.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const read = (name) => fs.readFileSync(path.join(uiDir, name), 'utf8');
const admin = { username: 'ann', role: 'admin' };

const provider = (id, more = {}) => ({ id, name: id, model: 'm', default_model: 'm', key_set: true, key_env: `${id.toUpperCase()}_API_KEY`, lists_models: true, ...more });
const model = (field) => ({ field, model: 'm', default_model: 'm' });
const answers = {
  '/api/auth/me': admin,
  '/api/accounts': { accounts: [{ id: 7, platform: 'h1', label: 'main', username: 'acme', token_set: true, totp_set: true, enabled: true }, { id: 8, platform: 'ywh', label: 'main', password_set: true, enabled: false }] },
  '/api/ai/providers': { active: 'deepseek', available: true, fallback: '', providers: [provider('deepseek', { active: true, keys: [{ n: 1, mask: '••••aaaa' }] }), provider('claudecode', { admin_only: true })],
    hunt_models: ['hunt_planner_model', 'hunt_brainstorm_model', 'hunt_worker_model', 'hunt_planner_max_calls'].map(model) },
  '/api/proxies': [{ id: 'p1', url: 'socks5://proxy.example.com:1080', status: 'healthy', enabled: true }],
  '/api/users': { users: [{ id: 2, username: 'mia', role: 'member', platform_names: ['mia-h', '<b>'] }] },
  '/api/mcp/status': { enabled: true, tools: 3 },
  '/api/mcp/member-tokens': { tokens: [{ id: 'm1', label: 'laptop' }] },
  '/api/backup/status': { enabled: true, latest: null },
  '/api/backup/list': { backups: [{ key: 'b/1', size_bytes: 1 }] },
  '/api/audit': { events: [{ timestamp: '2026-01-01T00:00:00Z', actor: 'ann', action: 'auth.login' }] },
  '/api/settings/gmail': { engine: true, allowed: true, client_set: true, client_id: 'app-1', accounts: [{ address: 'tester@example.com', ended: false, ends_at: 0 }], error: '' },
  '/api/health/detailed': { status: 'healthy', db_connected: true },
  '/api/settings/discord': { bot_set: true, mute_all: false, default: { channel: '', webhook_set: true }, categories: [{ id: 'findings', name: 'Findings', about: 'New ones.', channel: '11', webhook_set: true, muted: false, via: 'channel', of: 'findings' }] },
  '/api/settings/values': require('./server-settings-values.js')(),
  '/api/settings/discord/channels': { name: 'Scout', invite: 'https://discord.com/oauth2/authorize?client_id=1', servers: 1, channels: [{ id: '11', name: 'bugs', server: 'Hunting' }] },
};
const config = { chaos_key_set: true, pd_keys_count: 2, shodan_keys_set: true, shodan_keys_count: 1, ha_token_set: true, dockerhub_token_set: true, r2_access_key_set: true, r2_secret_key_set: true,
  binance_key_set: true, binance_secret_set: true, bybit_key_set: true, bybit_secret_set: true, subfinder_key_counts: { VIRUSTOTAL_API_KEY: 2, FOFA_KEY: 1 }, max_concurrent_scans: 12 };

// open draws Settings. An element that a script asks for is there when its id is in the
// page, in the container or in a panel that was filled later, and is new after a redraw.
async function open(me = admin) {
  let made = {};
  const listeners = {};
  const stub = (id) => ({ id, value: '', innerHTML: '', dataset: {}, style: {}, children: [], classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    querySelector(sel) { return this.innerHTML.includes(`id="${sel.slice(1)}"`) ? stub('') : null; }, querySelectorAll: () => [], addEventListener() {}, setAttribute() {}, appendChild(el) { this.children.push(el); }, focus() {} });
  const container = stub('settings-container');
  let drawn = '';
  Object.defineProperty(container, 'innerHTML', { get: () => drawn, set: (html) => { drawn = html; made = {}; } });
  container.addEventListener = (kind, fn) => { (listeners[kind] ||= []).push(fn); };
  const all = (el) => el.innerHTML + el.children.map(all).join('');
  const html = () => drawn + Object.values(made).map(all).join('');
  const document = {
    getElementById: (id) => (id === 'settings-container' ? container : made[id] || (html().includes(`id="${id}"`) ? (made[id] = stub(id)) : null)),
    querySelector: () => null, querySelectorAll: () => [], createElement: () => stub(''),
  };
  const window = {
    location: { pathname: '/settings', search: '', origin: 'https://autoar.example.com' }, history: { replaceState() {} },
    apiFetch: async (route) => answers[route] ?? {}, apiPost: async () => ({}), buildAuthHeaders: async (h) => h, showToast() {}, uiIcon: () => '',
    renderReportTemplates() {}, addEventListener() {},
    HuntEnginePage: { pages: () => [['LLM', 'llm', 'Settings'], ['Notifications', 'notify', 'Settings'], ['Chat bot', 'chat-bridge', 'Settings'], ['Logs', 'logs', 'Settings'], ['System Settings', 'settings', 'Settings'], ['MCP', 'mcp', 'Agents']]
      .map(([title, at, group]) => ({ title, url: `/hunts/system/${at}/`, group })) },
  };
  const sent = [];
  const fetch = async (route, opts) => { if (opts.body) sent.push(JSON.parse(opts.body)); return { ok: true, json: async () => answers[route] ?? { ok: true } }; };
  const ctx = { window, document, console, fetch, setTimeout, clearTimeout, URLSearchParams };
  for (const name of ['html-escape.js', 'settings.js', 'backup-ui.js', 'discord-settings.js', 'server-settings.js']) {
    vm.runInNewContext(read(name), ctx);
    if (window.HtmlEscapePage) window.esc = window.HtmlEscapePage.esc;
  }
  window.state = { view: 'settings', config, _me: me, _h1Sessions: {} };
  const settle = async () => { for (let i = 0; i < 5; i++) await new Promise(setImmediate); };
  window.SettingsPage.renderSettings();
  await settle();
  const fire = (kind, target) => (listeners[kind] || []).forEach((fn) => fn({ target }));
  return { page: window.SettingsPage, html, sent, settle, fire, document };
}

// The fields of every section as the page had them before its rows, and what its buttons call.
const FIELDS = {
  keys: ['pd-keys-input', 'shodan-keys-input', 'ha-token-input', 'ha-include-native-input', 'dockerhub-username-input', 'dockerhub-token-input', 'binance-key-input', 'binance-secret-input', 'bybit-key-input', 'bybit-secret-input',
    ...['VIRUSTOTAL_API_KEY', 'SECURITYTRAILS_API_KEY', 'GITHUB_TOKEN', 'BEVIGIL_API_KEY', 'CERTSPOTTER_API_KEY', 'FULLHUNT_API_KEY', 'INTELX_API_KEY', 'INTELX_HOST', 'URLSCAN_API_KEY', 'WHOISXMLAPI_API_KEY', 'THREATBOOK_API_KEY',
      'FOFA_EMAIL', 'FOFA_KEY', 'ZOOMEYEAPI_API_KEY', 'QUAKE_API_KEY'].map((env) => `sf-${env}`)],
  notifications: ['discord-settings'],
  timeouts: ['parallel-scans-input', 'nuclei-threads-input', 'timeout-scan-ceiling-input', 'timeout-pipeline-input', 'timeout-zerodays-input', 'timeout-nuclei-input', 'timeout-backup-input', 'timeout-misconfig-input',
    'timeout-katana-input', 'timeout-xss-input', 'bb-hunter-id-input', 'run-settings'],
  hunts: ['hunt-settings'],
  templates: ['report-templates-search', 'report-templates-import-file'],
  users: ['chpw-old', 'chpw-new'],
  status: ['r2-enabled-input', 'r2-account-id-input', 'r2-access-key-input', 'r2-secret-key-input', 'menu-settings'],
  mcp: ['mcp-token-out', 'mcp-member-label', 'mcp-member-token-out'],
  integrations: ['gmail-card'],
};
const LATER = ['acct-h1-label', 'acct-h1-username', 'acct-h1-email', 'acct-h1-password', 'acct-h1-token', 'acct-h1-totp_secret', 'acct-bc-token', 'acct-it-token', 'acct-ywh-totp_secret', 'acct-bizone-token', 'acct-cantina-token', 'acct-jb-token', 'acct-sa-email',
  'acct-edit-7-username', 'acct-edit-7-token', 'acct-share-8', 'ai-provider-select', 'ai-fallback-input', 'ai-only-active', 'ai-key-deepseek', 'ai-model-deepseek', 'ai-key-claudecode',
  'ai-hunt_planner_max_calls', 'ai-hunt-opencode-go', 'ai-hunt-commandcode', 'newuser-name', 'newuser-pass', 'newuser-role', 'backup-run-btn', 'backup-enabled-input', 'backup-interval-input', 'backup-keep-input',
  'backup-bucket-input', 'backup-autorestore-input', 'backup-save-btn', 'gmail-redirect', 'gmail-client-id', 'gmail-client-secret',
  'discord-bot-token', 'discord-findings-webhook', 'discord-default-webhook', 'srv-rescan-hours', 'srv-rescan-parallel', 'srv-rescan-type', 'srv-rescan-new', 'srv-digest-hours',
  ...['CVE_RADAR_INTERVAL_MINUTES', 'CVE_RADAR_CRITICAL_MIN', 'CVE_RADAR_HIGH_MIN', 'CVE_RADAR_EXTRA_KEYWORDS', 'POCDAY_HOST_CAP', 'POCDAY_FETCH_HOSTS', 'NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY', 'NUCLEI_TEMPLATE_AUTORUN_DRAFTS',
    'PROGRAM_MONITOR_PLATFORMS', 'PROGRAM_WATCH_INTERVAL', 'DISCLOSURE_WATCH_PROGRAMS', 'DISCLOSURE_WATCH_INTERVAL', 'AUTOAR_HUNT_ALLOW_HOSTS', 'AUTOAR_PUBLIC_URL', 'MENU_PICTURE', 'ARTEX_TASK_BUDGET_TOKENS', 'ARTEX_TASK_BUDGET_TURNS', 'ARTEX_TASK_BUDGET_COST', 'ARTEX_INTENT_BUDGET_TOKENS',
    'ARTEX_INTENT_BUDGET_TURNS', 'ARTEX_INTENT_BUDGET_COST'].map((name) => `srv-${name}`)];
const CALLS = ['addAccount', 'saveEditAccount', 'toggleAccount', 'checkAccount', 'checkAllAccounts', 'deleteAccount', 'copyAccountField', 'copyAccountTOTP', 'setAccountMoneyShare', 'copyEnvSecret', 'savePDKeys', 'testPDKeys', 'clearPDKeys',
  'saveShodanKeys', 'clearShodanKeys', 'saveHackAdvisorCreds', 'saveDockerHub', 'addSubfinderKey', 'setSubfinderKey', 'clearSubfinderKey', 'checkSubfinderEnvs', 'saveBinanceKeys', 'saveBybitKeys', 'saveTimeoutSettings', 'saveBBHunterID', 'showProxyForm', 'testProxyItem', 'editProxyItem', 'deleteProxyItem', 'changeMyPassword', 'refreshHealth', 'saveR2Settings', 'rotateMCP', 'copyMCPToken',
  'createMCPMember', 'copyMCPMemberToken', 'connectGmail', 'disconnectGmail', 'saveGmailAllMail', 'copyGmailRedirect'];

test('every setting is on the page, in its section', async () => {
  const x = await open();
  const html = x.html();
  const sections = Object.fromEntries(html.split(/<div class="settings-section[^"]*" data-tab="/).slice(1).map((s) => [s.slice(0, s.indexOf('"')), s]));
  for (const [tab, ids] of Object.entries(FIELDS)) for (const id of ids) assert.ok(sections[tab].includes(`id="${id}"`), `${tab}: ${id}`);
  for (const id of LATER) assert.ok(html.includes(`id="${id}"`), id);
  for (const name of CALLS) {
    assert.ok(html.includes(`window.SettingsPage.${name}(`), `a control calls ${name}`);
    assert.equal(typeof x.page[name], 'function', name);
  }
  for (const what of ['data-user-action="role"', 'data-user-action="reset"', 'data-user-action="toggle"', 'data-user-action="delete"', 'data-user-action="names"', 'id="user-names-2"', 'value="mia-h, &lt;b&gt;"', 'On the platforms: mia-h, &lt;b&gt;', 'These switches do not change the bell', 'data-user-action="add"', 'data-mcp-revoke="m1"', 'data-restore-key="b/1"', 'data-h1s-save="7"', 'data-ai-test="deepseek"',
    'data-ai-remove-key="deepseek"', 'data-ai-save-fallback', 'data-discord="test"', 'data-discord-channel="findings"', 'data-discord-switch="all"',
    ...['CVE_RADAR', 'CVE_RADAR_AI_REVIEW', 'RACE_PASS', 'POCDAY', 'NUCLEI_TEMPLATE_AUTORUN', 'PROGRAM_MONITOR', 'DISCLOSURE_WATCH', 'POC_SCAN_BRIDGE', 'autopilot', 'rescan', 'digest'].map((name) => `data-srv-switch="${name}"`)]) assert.ok(html.includes(what), what);
});

test('Hunts leads to the settings of the hunt engine and says what each is for', async () => {
  const html = (await open()).html();
  const section = html.slice(html.indexOf('data-tab="hunts"', html.indexOf('settings-panes'))).split('<div class="settings-section')[0];
  const rows = [...section.matchAll(/<div class="st-name">([^<]+) <\/div><div class="st-desc">([^<]+)<\/div>[\s\S]*?<a [^>]*href="([^"]+)" data-hunt-link aria-label="([^"]+)">Open<\/a>/g)].map(([, ...row]) => row);
  assert.deepEqual(rows.map(([name, , href, label]) => [name, href, label]), [['LLM', 'llm'], ['Notifications', 'notify'], ['Chat bot', 'chat-bridge'], ['Logs', 'logs'], ['System Settings', 'settings']]
    .map(([name, at]) => [name, `/hunts/system/${at}/`, `Open ${name}`]));
});

test('a member token says that it reaches the hunts', async () => {
  const html = (await open()).html();
  const about = html.slice(html.indexOf('Member tokens')).match(/For another agent or a teammate:[^<]*/)[0];
  for (const what of ['all but Users, MCP Server, Keys and Money', 'start AutoAi runs', 'delete them', 'delete findings']) assert.ok(about.includes(what), `${what}: ${about}`);
  assert.match(html, /POST \/mcp<\/code>: findings, scans, AutoAi runs,/);
});

test('no id is used twice, every label has its field, and every div is closed', async () => {
  const html = (await open()).html();
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(ids.filter((id, i) => ids.indexOf(id) !== i), []);
  for (const [, id] of html.matchAll(/<label for="([^"]+)"/g)) assert.ok(ids.includes(id), id);
  // A tag without its end shifts every section after it.
  assert.equal((html.match(/<div[\s>]/g) || []).length, (html.match(/<\/div>/g) || []).length);
  for (const [, key] of html.matchAll(/data-edit="([^"]+)"/g)) assert.ok(ids.includes(`edit-${key}`), key);
});

test('a member has every setting but those of Keys, Users, MCP Server, the backups and Money', async () => {
  const html = (await open({ username: 'mia', role: 'member' })).html();
  const { keys, users, mcp, ...open_ } = FIELDS;
  const closed = (id) => /^(newuser-|backup-|r2-)/.test(id) || id === 'acct-share-8';
  for (const id of [...Object.values(open_).flat(), ...LATER]) assert.equal(html.includes(`id="${id}"`), !closed(id), id);
  for (const id of [...keys, ...users, ...mcp]) assert.ok(!html.includes(`id="${id}"`), id);
});

test('typed text survives the save of another setting, and is gone once it is saved', async () => {
  const x = await open();
  const inEditor = (id, value) => ({ id, value, type: 'text', closest: () => ({}) });
  x.fire('input', inEditor('bb-hunter-id-input', 'acme'));
  x.fire('input', inEditor('ha-token-input', 'ha_1'));
  x.page.renderSettings();
  assert.equal(x.document.getElementById('bb-hunter-id-input').value, 'acme');
  const token = x.document.getElementById('ha-token-input');
  assert.equal(token.value, 'ha_1');

  // The editor of the token, as the browser has it.
  token.closest = () => ({ id: 'edit-hackadvisor', querySelectorAll: () => [token] });
  await x.page.saveHackAdvisorCreds();
  await x.settle();
  assert.deepEqual(x.sent.map((b) => b.ha_token), ['ha_1']);
  x.page.renderSettings();
  assert.equal(x.document.getElementById('ha-token-input').value, '');
  assert.equal(x.document.getElementById('bb-hunter-id-input').value, 'acme');

  x.page.clearSessionState(); // signing out
  x.page.renderSettings();
  assert.equal(x.document.getElementById('bb-hunter-id-input').value, '');
});

test('a share that was not saved is not shown after the redraw', async () => {
  const x = await open();
  x.fire('change', { id: 'acct-share-8', value: '50', type: 'select-one', closest: () => ({}) });
  await x.page.setAccountMoneyShare(8, '50');
  await x.settle();
  assert.equal(x.document.getElementById('acct-share-8').value, '');
});

test('Add user can be pressed twice while the list of users is not there', async () => {
  const x = await open();
  const click = () => x.fire('click', { closest: () => ({ dataset: { edit: 'gone' } }) });
  click();
  assert.doesNotThrow(click);
});
