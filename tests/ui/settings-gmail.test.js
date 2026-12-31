// Settings → Integrations → Gmail: how the admin connects accounts, what is shown of them, and what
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

const account = (address, more = {}) => ({ address, ended: false, ends_at: 0, ...more });
const ready = { engine: true, allowed: true, client_set: true, client_id: 'app-1', accounts: [], error: '' }; // the client is saved
const connected = { ...ready, accounts: [account('tester@example.com')] };
const two = { ...ready, accounts: [account('tester@example.com'), account("o'neil@example.com")] };
const empty = { ...ready, client_set: false, client_id: '' };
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
    uiConfirm: async () => true, renderReportTemplates() {},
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
  const x = open('https://autoar.example.com/settings?state=st4te&code=4/0abc&scope=x', { 'POST /api/settings/gmail/finish': { ...connected, warning: 'could not end the old one' }, 'GET /api/settings/gmail': connected });
  assert.deepEqual(x.seen.history, ['/settings']);
  await x.page.loadGmail();
  await x.page.loadGmail();
  assert.deepEqual(x.seen.asked, [['POST /api/settings/gmail/finish', { state: 'st4te', code: '4/0abc', error: '' }], ['GET /api/settings/gmail'], ['GET /api/settings/gmail']]);
  assert.match(x.card(), /could not end the old one[^]*tester@example\.com/);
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
  assert.match(x.card(), /Connect with Google/);
});

test('any other address is left alone', async () => {
  for (const address of ['https://autoar.example.com/settings', 'https://autoar.example.com/settings?code=1', 'https://autoar.example.com/settings?state=1', 'https://autoar.example.com/findings?state=open&code=1']) {
    const x = open(address, { 'GET /api/settings/gmail': empty });
    await x.page.loadGmail();
    assert.deepEqual([x.seen.history, x.window.state, x.seen.asked], [[], {}, [['GET /api/settings/gmail']]], address);
  }
});

// The buttons of a card: text, look, and what each one does.
// The switch for all mail is no button; Details behind it says what it opens.
const buttons = (html) => [...html.matchAll(/<button type="button" class="btn (btn-\w+) btn-sm" (?:onclick="window\.SettingsPage\.([^"]*)"|data-edit="([\w-]+)")[^>]*>([^<]*)<\/button>/g)]
  .map(([, look, run, edit, text]) => `${text}: ${run || `opens ${edit}`}${look === 'btn-primary' ? ', primary' : ''}`);
// Those of the last two rows, which every card with an account has.
const LAST = ['Details: opens all-mail', 'Add: opens researcher', 'Save: saveGmailAliases(), primary'];
// The text of a piece of the page, a space after each box and button.
const words = (html) => `>${html}`.split('<').map((p) => (/^\/(div|span|button|p|ol)>/.test(p) ? ' ' : '') + p.slice(p.indexOf('>') + 1)).join('').split(/\s+/).join(' ').trim();

test('nothing saved: one button, and behind it the one-time form', async () => {
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': empty });
  await x.page.loadGmail();
  const [row, form] = x.card().split('<div class="st-edit" id="edit-gmail" hidden>');
  assert.deepEqual(buttons(row), ['Connect with Google: opens gmail, primary']);
  assert.match(words(row), /^Gmail AutoAi runs sign up with addresses of these mailboxes, and read only the mails to those addresses\. Connect with Google$/);
  assert.match(words(form), /^Once for this AutoAR Google wants every site that reads Gmail registered by its owner\. After this, each account is one click\./);
  assert.deepEqual([...form.matchAll(/<li>(.*?)<\/li>/gs)].map((m) => words(m[1])), [
    'Open Google\'s page for a personal app, or Clients in a project of the user type "External", and make a client of the type "Web application" with the redirect address below. A personal app takes only the Google account that made it, and no other (Google says client_user_mismatch); "External" takes them all.',
    'Enable the Gmail API in the same project. If its user type is "External", set it to "In production" under Audience too: in "Testing" Google ends every account after 7 days.',
    'Paste the client ID and secret here. Google shows the secret only once. If it warns later that the app is not verified, go on: it is your own.',
  ]);
  assert.match(form, /value="https:\/\/autoar\.example\.com\/settings"/);
  assert.deepEqual([...form.matchAll(/<input[^>]* id="([\w-]+)"/g)].map((m) => m[1]), ['gmail-redirect', 'gmail-client-id', 'gmail-client-secret']);
  assert.deepEqual(buttons(form), ['Copy: copyGmailRedirect()', 'Save and connect: connectGmail(true), primary']);
  const links = [...form.matchAll(/<a [^>]*>/g)].map((m) => m[0]);
  assert.equal(links.length, 4);
  for (const l of links) assert.match(l, /^<a href="https:\/\/console\.cloud\.google\.com\/[a-z./]+" target="_blank" rel="noopener noreferrer">$/);
});

test('with a saved client Connect goes straight to Google, and the form is only for a change', async () => {
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': ready, 'POST /api/settings/gmail/connect': { url: 'https://accounts.google.com/o/oauth2/v2/auth?x=1' } });
  await x.page.loadGmail();
  const [row, form] = x.card().split('<div class="st-edit" id="edit-gmail" hidden>');
  assert.deepEqual(buttons(row), ['Connect with Google: connectGmail(), primary', 'Change Google app: opens gmail']);
  assert.match(form, /value="app-1" id="gmail-client-id"/);
  assert.match(form, /id="gmail-client-secret"[^>]*placeholder="Saved, type to replace"/);
  await x.page.connectGmail();
  assert.deepEqual(x.seen.asked.at(-1), ['POST /api/settings/gmail/connect', { redirect: 'https://autoar.example.com/settings' }]);
  assert.deepEqual(x.seen.went, ['https://accounts.google.com/o/oauth2/v2/auth?x=1']);
});

test('Save and connect sends the client once and goes on to Google', async () => {
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': empty, 'POST /api/settings/gmail/connect': { url: 'https://accounts.google.com/o/oauth2/v2/auth?x=1' } });
  await x.page.loadGmail();
  x.element('gmail-client-id').value = ' app-1 ';
  x.element('gmail-client-secret').value = 's3cret';
  await x.page.connectGmail(true);
  assert.deepEqual(x.seen.asked.at(-1), ['POST /api/settings/gmail/connect', { client_id: 'app-1', client_secret: 's3cret', redirect: 'https://autoar.example.com/settings' }]);
  assert.deepEqual(x.seen.went, ['https://accounts.google.com/o/oauth2/v2/auth?x=1']);
  // Who comes back with the Back button finds one click, and no secret.
  assert.match(x.card(), /connectGmail\(\)/);
  assert.doesNotMatch(x.card(), /s3cret/);

  const no = open('http://192.0.2.1/settings', { 'POST /api/settings/gmail/connect': new Error('Open AutoAR there.') });
  await no.page.connectGmail(true);
  assert.deepEqual([no.seen.went, no.seen.toasts], [[], [['error', 'Not connected', 'Open AutoAR there.']]]);
});

test('at an address that Google refuses the card says so and has no Connect', () => {
  const refused = /Google sends a browser back only to an https address with a domain name, or to localhost\. Open AutoAR there to connect\./;
  for (const [origin, ok] of [['http://autoar.example.com', false], ['https://192.0.2.1:8443', false], ['https://[2001:db8::1]', false], ['https://autoar', false], ['http://192.0.2.1:8000', false],
    ['https://autoar.example.com:8443', true], ['https://4.example.com', true], ['http://localhost:8000', true], ['http://127.0.0.1:8000', true], ['http://[::1]:8000', true], ['https://localhost', true]]) {
    const card = open(`${origin}/settings`).page.gmailCard(empty);
    assert.equal(refused.test(card), !ok, origin);
    assert.equal(card.includes(`value="${origin}/settings"`) && card.includes('connectGmail(true)'), ok, origin);
  }
  const { page } = open('http://autoar.example.com/settings');
  assert.deepEqual(buttons(page.gmailCard({ ...two, accounts: [two.accounts[0], account('b@example.com', { ended: true })] })), ['Disconnect: disconnectGmail(0)', 'Remove: disconnectGmail(1)', ...LAST], 'a connection is not lost by it');
});

test('two accounts have a row each, and Disconnect asks first and ends that one', async () => {
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': two, "DELETE /api/settings/gmail?address=o'neil%40example.com": { ...connected, warning: 'could not end it at Google' } });
  await x.page.loadGmail();
  const row = x.card().split('<div class="st-edit"')[0];
  assert.deepEqual(buttons(row), ['Add another: connectGmail(), primary', 'Change Google app: opens gmail']);
  assert.deepEqual(buttons(x.card()).slice(-5), ['Disconnect: disconnectGmail(0)', 'Disconnect: disconnectGmail(1)', ...LAST]);
  assert.equal(x.card().match(/>Connected</g).length, 2);
  assert.doesNotMatch(x.card(), /role="alert"|7 days: set|If this happens/);
  await x.page.disconnectGmail(1);
  assert.deepEqual(x.seen.asked.at(-1), ["DELETE /api/settings/gmail?address=o'neil%40example.com"]);
  assert.match(x.card(), /could not end it at Google/);
  assert.match(x.card(), /tester@example\.com/);
  assert.doesNotMatch(x.card(), /neil/);

  const asked = [];
  const kept = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': two }, { uiConfirm: async (text) => { asked.push(text); return false; } });
  await kept.page.loadGmail();
  await kept.page.disconnectGmail(0);
  assert.deepEqual(asked, ['Disconnect tester@example.com? AutoAi runs can no longer read the mails to its addresses.']);
  assert.deepEqual(kept.seen.asked, [['GET /api/settings/gmail']]);
});

test('the researcher addresses are one field, and what is refused stays in it', async () => {
  const address = 'hunter-7@wearehackerone.com';
  let answer = new Error('"x" is not an address of a platform.');
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': connected, 'POST /api/settings/gmail/aliases': () => { if (answer instanceof Error) throw answer; return answer; } });
  assert.doesNotMatch(x.page.gmailCard(empty), /gmail-aliases/);
  await x.page.loadGmail();
  x.element('gmail-aliases').value = 'x';
  await x.page.saveGmailAliases();
  assert.deepEqual(x.seen.asked.at(-1), ['POST /api/settings/gmail/aliases', { aliases: 'x' }]);
  assert.deepEqual(x.seen.toasts.at(-1), ['error', 'Not saved', '"x" is not an address of a platform.']);
  assert.doesNotMatch(x.card(), new RegExp(address));
  answer = { ...connected, aliases: [address, '<b>@intigriti.me'] };
  await x.page.saveGmailAliases();
  assert.match(x.card(), /hunter-7@wearehackerone\.com, &lt;b&gt;@intigriti\.me/);
  assert.doesNotMatch(x.card(), /<b>@/);
  assert.match(x.card(), /value="hunter-7@wearehackerone\.com, [^"]*"[^>]* id="gmail-aliases"|id="gmail-aliases"[^>]* value="hunter-7@wearehackerone\.com, /);
  // They stay when no mailbox is connected any more.
  assert.match(x.page.gmailCard({ ...ready, aliases: [address] }), /gmail-aliases/);
});

const SWITCH = /<input type="checkbox" role="switch" class="st-switch" aria-label="AutoAi runs may read all mail" (checked)? onchange="window\.SettingsPage\.saveGmailAllMail\(this\)" >/;
const allMailRow = (html) => html.split('<div class="st-item">').find((r) => r.includes('AutoAi runs may read all mail')) || '';

test('the switch for all mail says what it opens, and what hunts read now', () => {
  const { page } = open('https://autoar.example.com/settings');
  const off = page.gmailCard(connected), on = page.gmailCard({ ...connected, all_mail: true });
  assert.deepEqual([off, on].map((html) => html.match(SWITCH)[1]), [undefined, 'checked']);
  assert.match(off, /read only the mails to those addresses\./);
  assert.match(on, /may read all mail in them\./);
  assert.match(words(allMailRow(off)), /^AutoAi runs may read all mail Only mails to addresses AutoAR gave them\. Details/);
  assert.match(words(allMailRow(on)), /^AutoAi runs may read all mail Every mail, also login codes and password resets of other accounts\. Details/);
  for (const html of [off, on]) {
    const [, details] = html.split('<div class="st-edit" id="edit-all-mail" hidden>');
    const said = words(details.split('</div>')[0]);
    for (const what of [/^On: every AutoAi run with Email inbox can read every mail in the connected mailboxes/, /login codes and password resets of other accounts/, /goes to the AI models and stays in the run\. Members can open runs and tell them what to do, so they can read all this mail too\./,
      /bounty platforms and from Google stay hidden/, /Off: an AutoAi run reads only mails to addresses AutoAR gave it\.$/]) assert.match(said, what);
  }
  // Without an account there is nothing to open, but one that is on can be switched off.
  assert.doesNotMatch(page.gmailCard(ready), SWITCH);
  assert.match(page.gmailCard({ ...ready, all_mail: true }), SWITCH);
});

test('the switch for all mail saves at once, and goes back when that fails', async () => {
  let answer;
  const x = open('https://autoar.example.com/settings', { 'GET /api/settings/gmail': connected, 'POST /api/settings/gmail/all-mail': () => { if (answer instanceof Error) throw answer; return answer; } });
  await x.page.loadGmail();
  for (const on of [true, false]) {
    answer = { ...connected, all_mail: on };
    const box = { checked: on, disabled: false };
    await x.page.saveGmailAllMail(box);
    assert.deepEqual(x.seen.asked.at(-1), ['POST /api/settings/gmail/all-mail', { on }]);
    assert.equal(x.card().match(SWITCH)[1], on ? 'checked' : undefined);
    assert.equal(box.disabled, true, 'no second click while it is saved');
    assert.deepEqual(x.seen.toasts.at(-1), ['success', 'Saved', on ? 'AutoAi runs with Email inbox may read all mail.' : 'AutoAi runs read only mails to addresses AutoAR gave them.']);
  }
  answer = new Error('admin role required');
  const box = { checked: true, disabled: false };
  await x.page.saveGmailAllMail(box);
  assert.deepEqual([box, x.seen.toasts.at(-1)], [{ checked: false, disabled: false }, ['error', 'Not saved', 'admin role required']]);
  assert.equal(x.card().match(SWITCH)[1], undefined);
});

test('an account that ended or will end says what to do, the others do not', () => {
  const { page } = open('https://autoar.example.com/settings');
  const card = page.gmailCard({ ...ready, accounts: [account('a@example.com'), account('b@example.com', { ended: true }), account('c@example.com', { ends_at: Date.UTC(2026, 11, 29, 12) / 1000 })] });
  const [a, b, c] = card.split('<div class="st-item">').slice(2);
  assert.deepEqual([a, b, c].map(buttons), [['Disconnect: disconnectGmail(0)'], ['Connect again: connectGmail()', 'Remove: disconnectGmail(1)'], ['Disconnect: disconnectGmail(2)']]);
  assert.equal(words(a), 'a@example.com Connected Disconnect', 'no hint where nothing ends');
  assert.match(words(b), /^b@example\.com Ended If this happens every 7 days, the Google app is in "Testing": set it to "In production" under Audience\. /);
  assert.match(words(c), /^c@example\.com Connected Google ends this on [^ ]*2026[^ ]*\. A Google app in "Testing" loses its accounts after 7 days: set it to "In production" under Audience, then connect again\. /);
});

test('what is missing is said: the switch and the engine', () => {
  const { page } = open('https://autoar.example.com/settings');
  assert.match(page.gmailCard({ ...connected, allowed: false }), />Sign-ups are switched off on the server \(AUTOAR_HUNT_ALLOW_SENSITIVE\)\.</);
  assert.doesNotMatch(page.gmailCard(connected), /AUTOAR_HUNT_ALLOW_SENSITIVE/);
  const none = page.gmailCard({ ...empty, engine: false });
  assert.match(none, /AutoAi engine is not set up/);
  assert.doesNotMatch(none, /<input|<button/);
});

test('nothing from outside becomes markup', () => {
  const { page } = open('https://autoar.example.com/settings');
  const evil = '"><img src=x onerror=alert(1)>';
  for (const s of [{ ...ready, accounts: [account(evil), account(evil, { ended: true }), account(evil, { ends_at: 1 })] }, { ...ready, client_id: evil, error: evil, warning: evil }]) {
    assert.doesNotMatch(page.gmailCard(s, evil), /<img/);
  }
});

// What Settings shows to whom. A member gets all but Keys, Users and MCP Server.
function drawn(me, address = 'https://autoar.example.com/settings') {
  const x = open(address);
  let html = '';
  Object.defineProperty(x.element('settings-container'), 'innerHTML', { get: () => html, set: (v) => { html = v; } });
  Object.assign(x.window.state, { view: 'settings', config: {}, _me: me });
  x.page.renderSettings();
  return { html, tab: x.window.state._settingsTab, history: x.seen.history, asked: x.seen.asked.flat() };
}

test('of Settings a member gets all but Keys, Users and MCP Server', () => {
  const sections = (html) => [...new Set([...html.matchAll(/class="settings-section[^"]*" data-tab="(\w+)"/g)].map((m) => m[1]))];
  const tabs = (html) => [...html.matchAll(/class="settings-tab" data-tab="(\w+)"/g)].map((m) => m[1]);
  const closed = ['keys', 'users', 'mcp'];
  const all = drawn(admin);
  assert.ok(closed.every((tab) => sections(all.html).includes(tab)) && sections(all.html).length > 10, sections(all.html).join());
  for (const me of [{ username: 'bob', role: 'member' }, {}, null]) {
    const x = drawn(me);
    assert.deepEqual(sections(x.html), sections(all.html).filter((tab) => !closed.includes(tab)));
    assert.deepEqual(tabs(x.html), tabs(all.html).filter((tab) => !closed.includes(tab)));
    assert.doesNotMatch(x.html, /backup-card|>Backups</);
    assert.deepEqual(x.asked.filter((r) => /\/api\/(users|audit|mcp|backup|money|settings\/(provider-health|pd-keys|subfinder-keys))/.test(r)), []);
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
