// Settings → Integrations → Gmail: how the admin connects it, what is shown of it, and what
// happens to the code Google sends the browser back with.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');
const plain = (v) => JSON.parse(JSON.stringify(v));

const connected = { way: 'oauth', engine: true, allowed: true, client_id: 'app-1', secret_set: true, address: 'tester@example.com', ended: false, ends_at: 0, error: '' };
const empty = { ...connected, way: '', client_id: '', secret_set: false, address: '' };
const admin = { username: 'ann', role: 'admin', is_admin: true };

// stub is an element of the page with what settings.js uses of one.
const stub = () => ({ value: '', innerHTML: '', textContent: '', dataset: {}, style: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
  querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, setAttribute() {} });

// open loads the page at an address. answers are what the server says, by route.
// As in index.html, window.state is made by a script that comes after settings.js.
function open(address, answers = {}, extra = {}) {
  const at = new URL(address);
  const seen = { asked: [], toasts: [], history: [], went: [] };
  let elements = {};
  const element = (id) => (elements[id] ||= stub());
  // Drawing the whole of Settings makes every element in it anew.
  const container = Object.defineProperty(stub(), 'innerHTML', { set() { elements = { 'settings-container': container }; } });
  elements['settings-container'] = container;
  const ask = async (route, body) => {
    seen.asked.push(body === undefined ? [route] : [route, plain(body)]);
    const a = answers[route] ?? {}; // the other cards of Settings ask too
    if (a instanceof Error) throw a;
    return typeof a === 'function' ? a() : a;
  };
  const window = {
    location: { pathname: at.pathname, search: at.search, origin: at.origin, assign: (u) => seen.went.push(u) },
    history: { state: null, replaceState: (_s, _t, u) => seen.history.push(u) },
    showToast: (kind, title, msg) => seen.toasts.push([kind, title, msg]),
    apiFetch: (p) => ask('GET ' + p),
    apiPost: (p, body) => ask('POST ' + p, body),
    apiDelete: (p) => ask('DELETE ' + p),
    uiConfirm: async () => true, renderReportTemplates() {}, HuntConnectorsPage: { html: () => '', load() {} },
    uiIcon: () => '',
    ...extra,
  };
  const ctx = { window, document: { getElementById: element, querySelectorAll: () => [] }, console, setTimeout, clearTimeout, URLSearchParams };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);
  window.state = {};
  return { page: window.SettingsPage, window, seen, element, card: () => element('gmail-card').innerHTML };
}

test('back from Google the code is sent once and leaves the address', async () => {
  const x = open('https://autoar.example.com/settings?state=st4te&code=4/0abc&scope=x', { 'POST /api/settings/gmail/finish': connected, 'GET /api/settings/gmail': connected });
  assert.deepEqual(x.seen.history, ['/settings']);
  await x.page.loadGmail();
  await x.page.loadGmail();
  assert.deepEqual(x.seen.asked, [['POST /api/settings/gmail/finish', { state: 'st4te', code: '4/0abc', error: '' }], ['GET /api/settings/gmail'], ['GET /api/settings/gmail']]);
  assert.match(x.card(), /tester@example\.com/);
});

test('back from Google Settings opens on this card, and drawing it again loses nothing', async () => {
  let given;
  let is = empty;
  const x = open('https://autoar.example.com/settings?state=st4te&code=4/0abc', {
    'POST /api/settings/gmail/finish': () => new Promise((resolve) => { given = () => { is = connected; resolve(is); }; }), 'GET /api/settings/gmail': () => is, 'GET /api/auth/me': admin });
  Object.assign(x.window.state, { view: 'settings', config: {}, _me: admin });
  x.page.renderSettings();
  assert.equal(x.window.state._settingsTab, 'integrations');
  x.page.renderSettings(); // as loadProviderHealth does
  await new Promise(setImmediate);
  given();
  await new Promise(setImmediate);
  assert.match(x.card(), /tester@example\.com/);
  assert.equal(x.window.state._settingsTab, 'integrations');
  assert.equal(x.seen.asked.filter(([route]) => route === 'POST /api/settings/gmail/finish').length, 1);

  const plainly = open('https://autoar.example.com/settings', { 'GET /api/auth/me': admin });
  Object.assign(plainly.window.state, { view: 'settings', config: {}, _me: admin });
  plainly.page.renderSettings();
  assert.equal(plainly.window.state._settingsTab, 'platforms');
});

test('a refusal at Google stays on the card', async () => {
  const x = open('https://autoar.example.com/settings?state=st4te&error=access_denied', { 'POST /api/settings/gmail/finish': new Error('The permission was not given at Google.'), 'GET /api/settings/gmail': empty });
  await x.page.loadGmail();
  assert.deepEqual(x.seen.asked[0], ['POST /api/settings/gmail/finish', { state: 'st4te', code: '', error: 'access_denied' }]);
  assert.match(x.card(), /role="alert"[^>]*>Not connected\. The permission was not given at Google\./);
  assert.match(x.card(), /connectGmail\(\)/);
});

test('any other address is left alone', async () => {
  for (const address of ['https://autoar.example.com/settings', 'https://autoar.example.com/settings?code=1', 'https://autoar.example.com/settings?state=1', 'https://autoar.example.com/findings?state=open&code=1']) {
    const x = open(address, { 'GET /api/settings/gmail': empty });
    await x.page.loadGmail();
    assert.deepEqual([x.seen.history, x.window.state, x.seen.asked], [[], {}, [['GET /api/settings/gmail']]], address);
  }
});

test('the card says how to make the client and which address to enter', async () => {
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': empty });
  await x.page.loadGmail();
  const html = x.card();
  assert.match(html, /value="https:\/\/autoar\.example\.com\/settings"/);
  const words = (text) => text.replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
  assert.deepEqual([...html.matchAll(/<li>(.*?)<\/li>/gs)].map((m) => words(m[1])), [
    'Open Google\'s page for a personal app with the Gmail you want to use, and make a client of the type "Web application" with the redirect address below. Google shows its secret only once: paste the client ID and the secret below before you close that window.',
    'Enable the Gmail API in the same project.',
    'Press Connect, and allow it at Google.',
  ]);
  assert.match(words(html), /set the app to "In production" under Audience: in "Testing" Google ends the connection after 7 days\. When you connect, Google warns that it has not verified the app, and lets you go on\./);
  assert.doesNotMatch(html, /Disconnect/);
  const links = [...html.matchAll(/<a [^>]*>/g)].map((m) => m[0]).filter((l) => !l.includes('"https://myaccount.google.com/apppasswords"'));
  assert.ok(links.length >= 4);
  for (const l of links) assert.match(l, /^<a href="https:\/\/console\.cloud\.google\.com\/[a-z./]+" target="_blank" rel="noopener noreferrer">$/);
});

test('at an address that Google refuses the card says so, and only the app password is left', () => {
  const refused = /Google sends a browser back only to an https address with a domain name, or to localhost\. Open AutoAR there\./;
  for (const [origin, ok] of [['http://autoar.example.com', false], ['https://192.0.2.1:8443', false], ['https://[2001:db8::1]', false], ['https://autoar', false], ['http://192.0.2.1:8000', false],
    ['https://autoar.example.com:8443', true], ['https://4.example.com', true], ['http://localhost:8000', true], ['http://127.0.0.1:8000', true], ['http://[::1]:8000', true], ['https://localhost', true]]) {
    const card = open(`${origin}/settings`).page.gmailCard(empty);
    assert.equal(refused.test(card), !ok, origin);
    assert.equal(card.includes(`value="${origin}/settings"`) && card.includes('connectGmail()'), ok, origin);
    assert.match(card, /connectGmailPassword\(this\)/, 'an app password needs no address');
  }
  const { page } = open('http://autoar.example.com/settings');
  assert.match(page.gmailCard(connected), /Disconnect/, 'a connection is not lost by it');
});

test('an app password is sent once, and the card shows the connection or why not', async () => {
  const byPassword = { ...connected, way: 'app_password', client_id: '', secret_set: false };
  const x = open('https://autoar.example.com/settings', { 'POST /api/settings/gmail/password': byPassword });
  x.element('gmail-address').value = ' tester@example.com ';
  x.element('gmail-app-password').value = 'abcd efgh ijkl mnop';
  await x.page.connectGmailPassword();
  assert.deepEqual(x.seen.asked, [['POST /api/settings/gmail/password', { address: 'tester@example.com', password: 'abcd efgh ijkl mnop' }]]);
  assert.match(x.card(), /tester@example\.com · with an app password/);
  assert.doesNotMatch(x.card(), /abcd|<input/);

  const no = open('https://autoar.example.com/settings', { 'POST /api/settings/gmail/password': new Error('Google refused the login.') });
  await no.page.connectGmailPassword();
  assert.deepEqual(no.seen.toasts, [['error', 'Not connected', 'Google refused the login.']]);

  const ended = no.page.gmailCard({ ...byPassword, ended: true });
  assert.match(ended, /no longer takes the app password of tester@example\.com/);
  assert.doesNotMatch(ended.split('<details')[0], /Testing/);
});

test('connect sends the client and goes to Google', async () => {
  const x = open('https://autoar.example.com/settings', { 'POST /api/settings/gmail/connect': { url: 'https://accounts.google.com/o/oauth2/v2/auth?x=1' } });
  x.element('gmail-client-id').value = ' app-1 ';
  x.element('gmail-client-secret').value = 's3cret';
  await x.page.connectGmail();
  assert.deepEqual(x.seen.asked, [['POST /api/settings/gmail/connect', { client_id: 'app-1', client_secret: 's3cret', redirect: 'https://autoar.example.com/settings' }]]);
  assert.deepEqual(x.seen.went, ['https://accounts.google.com/o/oauth2/v2/auth?x=1']);

  const no = open('http://192.0.2.1/settings', { 'POST /api/settings/gmail/connect': new Error('Open AutoAR there.') });
  await no.page.connectGmail();
  assert.deepEqual([no.seen.went, no.seen.toasts], [[], [['error', 'Not connected', 'Open AutoAR there.']]]);
});

test('connected it shows the address and Disconnect, which asks first', async () => {
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': connected, 'DELETE /api/settings/gmail': { ...empty, client_id: 'app-1', secret_set: true, warning: 'could not end it at Google' } });
  await x.page.loadGmail();
  assert.match(x.card(), /tester@example\.com/);
  assert.match(x.card(), /disconnectGmail\(\)/);
  assert.doesNotMatch(x.card(), /gmail-client-secret|role="alert"/);
  await x.page.disconnectGmail();
  assert.deepEqual(x.seen.asked.at(-1), ['DELETE /api/settings/gmail']);
  assert.match(x.card(), /could not end it at Google/);
  assert.match(x.card(), /value="app-1" id="gmail-client-id"/);
  assert.match(x.card(), /id="gmail-client-secret"[^>]*placeholder="Saved, type to replace"/);

  const kept = open('https://autoar.example.com/settings', {}, { uiConfirm: async () => false });
  await kept.page.disconnectGmail();
  assert.deepEqual(kept.seen.asked, []);
});

test('what is missing is said: the switch, the engine, a connection that ended or will end', () => {
  const { page } = open('https://autoar.example.com/settings');
  assert.match(page.gmailCard({ ...connected, allowed: false }), /Set AUTOAR_HUNT_ALLOW_SENSITIVE=1 in \.env and run docker compose up -d\. A restart alone does not load it\./);
  assert.doesNotMatch(page.gmailCard(connected), /AUTOAR_HUNT_ALLOW_SENSITIVE/);
  const none = page.gmailCard({ ...empty, engine: false });
  assert.match(none, /no hunt engine/);
  assert.doesNotMatch(none, /<input|<button/);
  const ended = page.gmailCard({ ...connected, ended: true });
  assert.match(ended.replace(/<[^>]*>/g, ''), /^\s*Google ended the connection to tester@example\.com\. Press Connect to allow it again\. If this happens every 7 days, the app is in "Testing": set it to "In production" under Audience\./);
  assert.match(ended, /connectGmail\(\)/);
  const ends = page.gmailCard({ ...connected, ends_at: Date.UTC(2026, 11, 29, 12) / 1000 });
  assert.match(ends, /Google ends this connection on [^<]*2026/);
  assert.match(ends, /"In production"/);
});

test('nothing from outside becomes markup', () => {
  const { page } = open('https://autoar.example.com/settings');
  const evil = '"><img src=x onerror=alert(1)>';
  for (const s of [{ ...connected, address: evil }, { ...connected, address: evil, ended: true }, { ...empty, client_id: evil, error: evil, warning: evil }]) {
    assert.doesNotMatch(page.gmailCard(s, evil), /<img/);
  }
});

// What Settings shows to whom. A member gets the report templates and nothing else.
function drawn(me, address = 'https://autoar.example.com/settings') {
  const x = open(address);
  let html = '';
  Object.defineProperty(x.element('settings-container'), 'innerHTML', { get: () => html, set: (v) => { html = v; } });
  Object.assign(x.window.state, { view: 'settings', config: {}, _me: me });
  x.page.renderSettings();
  return { html, tab: x.window.state._settingsTab, history: x.seen.history, asked: x.seen.asked.flat() };
}

test('of Settings a member gets the report templates and nothing else', () => {
  const sections = (html) => [...new Set([...html.matchAll(/class="settings-section[^"]*" data-tab="(\w+)"/g)].map((m) => m[1]))];
  const all = drawn(admin);
  assert.ok(sections(all.html).includes('integrations') && sections(all.html).includes('templates') && sections(all.html).length > 8, sections(all.html).join());
  for (const me of [{ username: 'bob', role: 'member' }, {}, null]) {
    const x = drawn(me);
    assert.deepEqual([sections(x.html), x.asked], [['templates'], []]);
    assert.doesNotMatch(x.html, /type="password"|settings-nav|gmail|backup/i);
  }
});

test('the page of the report templates is a section of Settings now', () => {
  for (const at of ['/report-templates', '/ui/report-templates/']) {
    const x = drawn(admin, `https://autoar.example.com${at}`);
    assert.deepEqual([x.tab, x.history], ['templates', ['/settings']], at);
  }
});

test('Settings asks for the storage of the backups, not for a bucket of scan results', () => {
  const { html } = drawn(admin);
  for (const id of ['r2-enabled-input', 'r2-account-id-input', 'r2-access-key-input', 'r2-secret-key-input']) assert.ok(html.includes(`id="${id}"`), id);
  assert.doesNotMatch(html, /r2-bucket|public-url|R2_BUCKET_NAME|R2_PUBLIC_URL/i);
  assert.doesNotMatch(source, /r2_bucket\b|r2_public_url/);
});
