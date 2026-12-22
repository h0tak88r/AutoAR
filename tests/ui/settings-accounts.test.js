// Settings → Platform accounts: HackerOne web sessions live inside the account
// rows (no second list), bugbounty.sa keeps only its login, and a request that
// never reaches the server says nothing was saved.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');

function loadSettings(extra = {}) {
  const toasts = [];
  const window = {
    state: {},
    showToast: (kind, title, msg) => toasts.push({ kind, title, msg }),
    ...extra.window,
  };
  const document = { getElementById: extra.getElementById || (() => null), querySelectorAll: () => [] };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  // The page escapes through window.esc, which the app wires to html-escape.js.
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  return { page: window.SettingsPage, toasts, window };
}

test('the Notion program source and the separate HackerOne session list are gone', () => {
  assert.doesNotMatch(source, /notion/i);
  assert.doesNotMatch(source, /settings-h1-sessions/);
  assert.doesNotMatch(source, /HackerOne web sessions/);
  assert.doesNotMatch(source, /refreshBBSAPrograms|saveBBSADatabase|saveNotionToken/);
});

test('bugbounty.sa stores email and password, with the 2FA secret optional', () => {
  const { page } = loadSettings();
  const sa = page.ACCT_PLATFORMS.find((p) => p.id === 'sa');
  assert.deepEqual(Array.from(sa.fields), ['email', 'password', 'totp_secret']);
  assert.doesNotMatch(sa.help, /notion/i);
  assert.match(source, /totp_secret: '2FA secret \(optional\)'/);
});

test('an account without a web session shows it as optional, with no Clear', () => {
  const { page } = loadSettings();
  const html = page.h1SessionStrip({ id: 2, email: 'login@example.test' }, undefined);
  assert.match(html, /acct-session-state none">Not set</);
  assert.match(html, /optional, only credential claims use it/);
  assert.match(html, /data-h1s-edit="2"[^>]*>Add session</);
  assert.doesNotMatch(html, /data-h1s-clear/);
  assert.match(html, /id="h1sform-2" hidden/);
  assert.match(html, /defaults to login@example\.test/);
});

test('an expired session offers Update and Clear and names the claims email once', () => {
  const { page } = loadSettings();
  const html = page.h1SessionStrip({ id: 7, email: 'login@example.test' }, {
    has_session: true, status: 'expired', cred_email: 'claims@example.test', effective_cred_email: 'claims@example.test',
  });
  assert.match(html, /acct-session-state expired">Expired</);
  assert.match(html, /data-h1s-edit="7"[^>]*>Update</);
  assert.match(html, /data-h1s-clear="7"/);
  assert.equal(html.split('claims use claims@example.test').length - 1, 1);
  assert.match(html, /data-h1s-email[^>]*value="claims@example\.test"/);
});

test('session strip escapes account and session text', () => {
  const { page } = loadSettings();
  const evil = '"><img src=x onerror=alert(1)>';
  const html = page.h1SessionStrip({ id: '3"><b>', email: evil }, {
    has_session: true, status: 'ok', cred_email: evil, effective_cred_email: evil,
  });
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /<b>/);
  assert.match(html, /acct-session-state active">Active</);
  assert.match(html, /data-h1s-edit="NaN"/); // a non-numeric id never reaches markup
});

test('a request that never reached the server says nothing was saved', async () => {
  const inputs = { 'acct-sa-label': { value: 'main' }, 'acct-sa-email': { value: 'a@example.test' }, 'acct-sa-password': { value: 'pw' }, 'acct-sa-totp_secret': { value: '' } };
  const posted = [];
  const { page, toasts } = loadSettings({
    getElementById: (id) => inputs[id] || null,
    window: {
      apiPost: async (url, body) => { posted.push([url, body]); throw new TypeError('Load failed'); },
    },
  });
  await page.addAccount('sa');
  assert.equal(posted.length, 1);
  assert.equal(posted[0][1].totp_secret, '');
  assert.deepEqual(toasts.map((t) => t.title), ['Add failed']);
  assert.match(toasts[0].msg, /nothing was saved/);
  assert.equal(page.saveErrorMessage(new Error('label taken')), 'label taken');
});

// v5.35.3 shipped two stray </div> after the removed Notion section: they
// closed the right-hand column early and every later section spilled under it.
function settingsTemplate() {
  const start = source.indexOf('el.innerHTML = `', source.indexOf('function renderSettings'));
  const end = source.indexOf('enhanceSections(el);', start);
  assert.ok(start > 0 && end > start);
  return source.slice(start, end);
}

test('the row of a new member token is there only once there is one', async () => {
  assert.match(source, /id="mcp-member-new" hidden>/);
  const byId = { 'mcp-member-label': { value: 'Mia' }, 'mcp-member-new': { hidden: true }, 'mcp-member-token-out': { focus() {}, select() {} } };
  const { page } = loadSettings({ getElementById: (id) => byId[id] || null, window: { apiPost: async () => ({ token: 'a-token' }), apiFetch: async () => ({}) } });
  await page.createMCPMember();
  assert.equal(byId['mcp-member-new'].hidden, false);
  assert.equal(byId['mcp-member-token-out'].value, 'a-token');
});

test('the Settings page template opens and closes the same number of divs', () => {
  const tpl = settingsTemplate();
  const opens = (tpl.match(/<div[\s>]/g) || []).length;
  const closes = (tpl.match(/<\/div>/g) || []).length;
  assert.equal(opens, closes);
});

test('Binance and Bybit keys share one Money Management section on the Platforms tab', () => {
  const sections = settingsTemplate().split('<div class="settings-section" data-tab="');
  const money = sections.filter((sec) => /binance-key-input|bybit-key-input/.test(sec));
  assert.equal(money.length, 1);
  assert.ok(money[0].startsWith('platforms"'));
  for (const id of ['binance-key-input', 'binance-secret-input', 'bybit-key-input', 'bybit-secret-input']) {
    assert.ok(money[0].includes(`'${id}'`), id);
  }
});
