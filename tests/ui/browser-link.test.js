// The browser extension that links a browser to a hunt (internal/browserlink/extension): its real
// worker on a pretended Chrome, which shows it only what its permissions cover.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { pathToFileURL } = require('node:url');

const dir = path.resolve(__dirname, '../../internal/browserlink/extension');
const load = (file, query = '') => import(pathToFileURL(path.join(dir, file)).href + query);
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((r) => setImmediate(r)); };

const SERVER = 'https://autoar.example.com';
const SCOPE = ['*.example.com', 'app.example.org', 'api.example.org'];
const TOKEN = 'link-token-of-the-test';
const covered = (origins, url) => origins.some((o) => {
  if (o === '*://*/*') return true;
  const [, scheme, host] = /^(\*|https?):\/\/([^/]+)\//.exec(o);
  const u = new URL(url);
  if (scheme !== '*' && `${scheme}:` !== u.protocol) return false;
  return host.startsWith('*.') ? u.hostname === host.slice(2) || u.hostname.endsWith(host.slice(1)) : u.host === host;
});
const cookie = (name, value, domain, more = {}) => ({
  name, value, domain, hostOnly: !domain.startsWith('.'), path: '/', secure: true, httpOnly: true, sameSite: 'lax', ...more,
});

Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    userAgent: 'UA/1',
    userAgentData: { platform: 'macOS', brands: [{ brand: 'Chromium', version: '142' }, { brand: 'Not_A Brand', version: '99' }, { brand: 'Brave', version: '142' }] },
  },
});
let runs = 0;

// browser starts the worker. answers holds what AutoAR says instead of yes; jar is the browser's cookies.
async function browser(t, { linked = true, kept = {}, origins = [`${SERVER}/*`], jar = [], answers = {}, allow = true, agents = false, lent = false, tabs = [] } = {}) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.UTC(2030, 0, 1) });
  const on = {};
  const event = (name) => ({ addListener: (fn, ...how) => {
    const before = on[name];
    on[name] = before ? (...args) => Promise.all([before(...args), fn(...args)]) : fn;
    h.listens[name] = how;
  }, removeListener: () => { delete on[name]; } });
  const store = (data) => ({
    data,
    get: async (wanted) => ({ ...structuredClone(wanted), ...structuredClone(data) }),
    set: async (more) => { Object.assign(data, structuredClone(more)); },
  });
  const h = { on, calls: [], asked: [], alarms: {}, badge: '', listens: {}, commands: [], origins: [...origins], jar, answers, allow, body: { body: 'text' }, closesPopup: false, scripts: [], injected: [], notices: [], shown: {}, tabs };
  const site = (pattern) => ({ pattern, cookies: 1, strong: 1, gone: false, authorization: false, sent: 1, error: '' });
  h.local = store(linked ? {
    link: { token: TOKEN, name: 'attacker', hunt: { id: 12, name: 'Acme', state: 'running' }, scope: SCOPE },
    sites: Object.fromEntries(Object.entries(kept).map(([host, pattern]) => [host, site(pattern)])),
  } : {});
  if (agents) h.local.data.agents = true;
  if (lent) h.local.data.drive = { on: true, error: '' };
  h.session = store({});
  h.chrome = {
    action: { setBadgeText: ({ text }) => { h.badge = text; }, setBadgeBackgroundColor() {} },
    alarms: {
      get: async (name) => h.alarms[name],
      create: async (name, how) => { h.alarms[name] = how; },
      clear: async (name) => { delete h.alarms[name]; },
      clearAll: async () => { h.alarms = {}; },
      onAlarm: event('alarm'),
    },
    cookies: {
      getAll: async ({ partitionKey }) => h.jar.filter((c) => (partitionKey || !c.partitionKey) && covered(h.origins, `https://${c.domain.replace(/^\./, '')}/`)),
      onChanged: event('cookie'),
    },
    debugger: {
      attach: async () => {},
      detach: async () => { h.commands.push('detach'); },
      sendCommand: async (_target, method) => { h.commands.push(method); return method === 'Network.getResponseBody' ? h.body : {}; },
      onEvent: event('debug'),
      onDetach: event('detach'),
    },
    permissions: {
      request: async (what) => {
        h.asked.push(what);
        if (!h.allow) return false;
        h.origins.push(...what.origins);
        await on.permission(what);
        return h.closesPopup ? new Promise(() => {}) : true;
      },
      contains: async (what) => what.origins.every((o) => h.origins.includes(o) || h.origins.includes('*://*/*')),
      getAll: async () => ({ origins: [...h.origins] }),
      remove: async (what) => { h.origins = h.origins.filter((o) => !what.origins.includes(o)); },
      onAdded: event('permission'),
    },
    runtime: {
      getURL: (file) => `chrome-extension://fake/${file}`,
      onMessage: event('message'),
      onStartup: event('startup'),
      sendMessage: (message) => new Promise((done) => { on.message(message, { url: 'chrome-extension://fake/popup.html' }, done); }),
    },
    scripting: {
      getRegisteredContentScripts: async ({ ids }) => h.scripts.filter((s) => ids.includes(s.id)),
      registerContentScripts: async (more) => { h.scripts.push(...more); },
      unregisterContentScripts: async ({ ids }) => { h.scripts = h.scripts.filter((s) => !ids.includes(s.id)); },
      executeScript: async (what) => { h.injected.push(what); },
    },
    notifications: {
      create: async (id, what) => { h.notices.push([id, what.message]); h.shown[id] = what; },
      clear: async (id) => delete h.shown[id],
      onClicked: event('notice'),
    },
    tabs: { query: async () => h.tabs, onCreated: event('opened'), onRemoved: event('closed') },
    storage: { local: h.local, session: h.session },
    webRequest: { onBeforeSendHeaders: event('request') },
  };
  h.fetch = async (url, init = {}) => {
    if (url.startsWith('chrome-extension:')) return { json: async () => ({ server: SERVER }) };
    assert.ok(url.startsWith(`${SERVER}/api/browser-link`), url);
    assert.equal(init.credentials, 'omit');
    const call = { method: init.method, path: url.slice(`${SERVER}/api/browser-link`.length), auth: init.headers.Authorization, body: init.body && JSON.parse(init.body) };
    h.calls.push(call);
    const answer = h.answers[`${call.method} ${call.path.split('?')[0]}`] ?? h.answers['*'];
    if (answer === 'offline' || answer instanceof Promise) { // one that keeps the browser waiting
      await answer;
      throw new TypeError('fetch failed');
    }
    if (answer) return { ok: answer.status < 300, status: answer.status, json: async () => answer.body };
    if (call.path === '/claim') return { ok: true, status: 201, json: async () => ({ token: TOKEN, hunt: { id: 12, name: 'Acme' }, sites: SCOPE }) };
    if (call.path === '/drive' && call.method === 'POST') return new Promise(() => {}); // no step for now
    if (call.path === '/traffic') return { ok: true, status: 200, json: async () => ({ ingested: call.body.exchanges.length, failed: 0 }) };
    if (call.method === 'GET') return { ok: true, status: 200, json: async () => ({ hunt: { id: 12, name: 'Acme', state: 'paused' }, sites: SCOPE }) };
    return { ok: true, status: 204, json: async () => { throw new SyntaxError('no body'); } };
  };
  h.send = (type, more) => h.chrome.runtime.sendMessage({ type, ...more });
  // asAgent is a message of AutoAR's page in tab 3, as Chrome shows its sender.
  h.asAgent = (type, more, sender) => new Promise((done) => {
    on.message({ type, ...more }, { id: 'fake', url: `${SERVER}/browser-link`, tab: { id: 3 }, frameId: 0, ...sender }, done);
  });
  h.press = async (action, asks) => { const { press } = await load('press.js'); void press(h.chrome, action, asks); await settle(); };
  h.tick = async (ms) => { t.mock.timers.tick(ms); await settle(); };
  h.puts = () => h.calls.filter((c) => c.method === 'PUT').map((c) => c.body);
  h.changed = async (c) => { on.cookie({ cookie: c }); await settle(); };
  h.request = async (url, headers, more = {}) => {
    const { origin } = new URL(url);
    const from = more.initiator ?? origin;
    if (!covered(h.origins, url) || !covered(h.origins, `${from}/`)) return; // Chrome shows it to nobody else
    on.request({ url, type: 'xmlhttprequest', initiator: from, ...more, requestHeaders: Object.entries(headers).map(([name, value]) => ({ name, value })) });
    await settle();
  };
  // sent are the recorded exchanges as they reached AutoAR.
  h.sent = () => h.calls.filter((c) => c.path === '/traffic').flatMap((c) => c.body.exchanges);
  h.debug = (method, params) => on.debug({ tabId: 7 }, `Network.${method}`, params);
  // visit is one request over the wire; order tells when its two events with the real headers come.
  h.visit = (id, url, { order = 'first', set = 'sid=new; HttpOnly' } = {}) => {
    const wire = () => {
      h.debug('requestWillBeSentExtraInfo', { requestId: id, headers: { ':path': '/', Cookie: `sid=${id}`, Host: new URL(url).host } });
      h.debug('responseReceivedExtraInfo', { requestId: id, headers: { 'Set-Cookie': set } });
    };
    if (order === 'first') wire();
    h.debug('requestWillBeSent', { requestId: id, request: { method: 'GET', url, headers: { Accept: '*/*' } } });
    h.debug('responseReceived', { requestId: id, hasExtraInfo: true, response: { status: 200, headers: { 'Content-Type': 'text/html' } } });
    h.debug('loadingFinished', { requestId: id });
    if (order === 'last') wire();
  };
  globalThis.chrome = h.chrome;
  globalThis.fetch = h.fetch;
  await load('background.js', `?${++runs}`);
  await settle();
  return h;
}

test('the manifest asks for no site at install and lets no page or other extension in', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.name, 'AutoAR Browser Link');
  assert.equal(manifest.version, '1.3.1');
  assert.deepEqual(manifest.permissions, ['activeTab', 'alarms', 'cookies', 'debugger', 'notifications', 'scripting', 'storage', 'tabGroups', 'webRequest']);
  assert.deepEqual(manifest.optional_host_permissions, ['*://*/*']);
  for (const key of ['host_permissions', 'content_scripts', 'externally_connectable', 'web_accessible_resources', 'content_security_policy']) {
    assert.equal(manifest[key], undefined, key);
  }
  for (const file of [...Object.values(manifest.icons), manifest.background.service_worker, manifest.action.default_popup]) {
    assert.ok(fs.existsSync(path.join(dir, file)), file);
  }
  const code = fs.readdirSync(dir).filter((f) => /\.(js|html)$/.test(f)).map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
  assert.doesNotMatch(code, /console\.|\beval\(|innerHTML|https?:\/\/[a-z]/);
});

test('scope: a wildcard covers the names under it, the widest entry is the one to ask for', async () => {
  const { patternFor, originOf, sentTo, hidden } = await load('scope.js');
  const scope = ['app.example.com', '*.eu.example.com', '*.example.com', 'app.example.org'];
  assert.equal(patternFor(scope, 'app.example.com'), '*.example.com');
  assert.equal(patternFor(scope, 'a.eu.example.com'), '*.example.com');
  assert.equal(patternFor(scope, 'app.example.org'), 'app.example.org');
  for (const outside of ['example.com', 'notexample.com', 'example.com.evil.test', 'x.app.example.org', '']) {
    assert.equal(patternFor(scope, outside), '', outside);
  }
  assert.equal(originOf('*.example.com'), '*://*.example.com/*');

  assert.ok(sentTo(cookie('a', '1', '.example.com'), 'app.example.com'));
  assert.ok(sentTo(cookie('a', '1', 'app.example.com', { path: '/api' }), 'app.example.com'));
  assert.ok(!sentTo(cookie('a', '1', 'example.com'), 'app.example.com'), 'host-only of the parent');
  assert.ok(!sentTo(cookie('a', '1', 'api.example.com'), 'app.example.com'));
  const partitioned = (top) => cookie('a', '1', 'app.example.com', { partitionKey: { topLevelSite: top } });
  assert.ok(sentTo(partitioned('https://example.com'), 'app.example.com'));
  assert.ok(!sentTo(partitioned('https://example.net'), 'app.example.com'));
  assert.deepEqual(hidden('sid=a=b; known=1; odd', [cookie('known', '1', 'app.example.org')], 'app.example.org').map((c) => [c.name, c.value]), [['sid', 'a=b']]);
});

test('connect: a code in any spelling, the permission for AutoAR only, the token in local storage only', async (t) => {
  const h = await browser(t, { linked: false, origins: [] });
  assert.equal((await h.send('state')).link, null);
  await h.press({ type: 'connect', code: 'k7qdm2xr', name: ' attacker ' }, [`${SERVER}/*`]);
  assert.deepEqual(h.asked, [{ origins: [`${SERVER}/*`] }]);
  const claims = h.calls.filter((c) => c.path === '/claim');
  assert.equal(claims.length, 1, 'the click and the granted permission do it once');
  assert.deepEqual([claims[0].body.code, claims[0].body.name, claims[0].auth], ['K7QD-M2XR', 'attacker', undefined]);
  assert.equal(claims[0].body.browser, 'Brave 142 on macOS');

  const state = await h.send('state', { url: 'https://app.example.com/' });
  assert.deepEqual(state.link, { name: 'attacker', hunt: { id: 12, name: 'Acme', state: 'paused' } });
  assert.doesNotMatch(JSON.stringify([state, h.session.data]), new RegExp(TOKEN));
  assert.equal(h.local.data.link.token, TOKEN);
  assert.equal(h.calls.at(-1).auth, `Bearer ${TOKEN}`);
  assert.deepEqual(h.alarms.refresh, { periodInMinutes: 5 });
});

test('connect: a wrong code says why, and goes on alone when Chrome’s question closes the popup', async (t) => {
  const h = await browser(t, { linked: false, origins: [], answers: { 'POST /claim': { status: 404, body: { error: 'This code is wrong or too old.' } } } });
  h.closesPopup = true;
  await h.press({ type: 'connect', code: 'AAAABBBB', name: 'attacker' }, [`${SERVER}/*`]);
  const state = await h.send('state');
  assert.equal(state.link, null);
  assert.equal(state.error, 'This code is wrong or too old.');
  assert.equal(h.badge, '');
});

test('a tab is offered only in scope, with the one permission it needs', async (t) => {
  const h = await browser(t);
  const tab = async (url) => (await h.send('state', { url })).tab;
  assert.deepEqual(await tab('https://app.example.com/a?b'), { host: 'app.example.com', own: false, origin: '*://*.example.com/*' });
  assert.deepEqual(await tab('https://app.example.org/'), { host: 'app.example.org', own: false, origin: '*://app.example.org/*' });
  assert.equal((await tab('https://shop.example.net/')).origin, '');
  assert.deepEqual(await tab(`${SERVER}/ui/`), { host: 'autoar.example.com', own: true, origin: '' }, 'AutoAR itself, also when the scope covers it');
  assert.equal((await tab('chrome://extensions')).host, '');

  await h.press({ type: 'keep', host: 'shop.example.net' }, ['*://shop.example.net/*']);
  assert.match((await h.send('state')).error, /outside the AutoAi run’s scope/);
  assert.deepEqual(h.puts(), []);
});

test('the address of the tab is found also while Chrome hides it, and read anew each time', async () => {
  const { here } = await load('tab.js');
  const open = (tab, targets) => ({
    tabs: { query: async (which) => { assert.deepEqual(which, { active: true, currentWindow: true }); return tab ? [tab] : []; } },
    debugger: { getTargets: async () => { if (!targets) throw new Error('no'); return targets; } },
  });
  const shown = 'https://app.example.com/a';
  const targets = [
    { type: 'worker', tabId: 7, url: 'https://app.example.com/worker.js' },
    { type: 'page', tabId: 8, url: 'https://shop.example.net/' },
    { type: 'page', tabId: 7, url: shown, title: 'Acme' },
  ];
  assert.deepEqual(await here(open({ id: 7, url: 'chrome://newtab/' }, targets)), { id: 7, url: 'chrome://newtab/' }, 'what Chrome shows counts');
  assert.deepEqual(await here(open({ id: 7 }, targets)), { id: 7, url: shown, title: 'Acme' });
  assert.equal((await here(open({ id: 9 }, targets))).url, undefined);
  assert.equal((await here(open({ id: 7 }))).url, undefined);
  assert.equal(await here(open()), undefined);

  const popup = fs.readFileSync(path.join(dir, 'popup.js'), 'utf8');
  assert.match(popup, /async function ask\(type, more\) \{\s+tab = await here\(chrome\);/, 'the page can go on while the popup is open');
});

// linkPage opens AutoAR's page /browser-link with a pretended document.
function linkPage(hash) {
  const page = path.join(dir, '../page');
  const html = fs.readFileSync(path.join(page, 'index.html'), 'utf8');
  const element = (id) => {
    assert.ok(html.includes(`id="${id}"`), `the page has no ${id}`);
    return (h.elements[id] ??= { ...made(), hidden: new RegExp(`id="${id}"[^>]* hidden>`).test(html) });
  };
  const made = () => ({ textContent: '', hidden: false, disabled: false, children: [], label: '',
    append(...more) { this.children.push(...more); }, replaceChildren(...now) { this.children = now; },
    setAttribute(name, value) { if (name === 'aria-label') this.label = value; }, addEventListener(_name, fn) { this.click = fn; } });
  const inside = (e) => [e, ...e.children.flatMap(inside)];
  const h = { elements: {}, on: {}, timers: [], location: { hash, pathname: '/browser-link', origin: SERVER }, went: [], posted: [], polls: [], now: Date.UTC(2030, 0, 1, 12) };
  h.document = { title: /<title>(.*)<\/title>/.exec(html)[1], getElementById: element, createElement: (tag) => ({ ...made(), tag }),
    querySelectorAll: () => Object.values(h.elements).flatMap(inside).filter((e) => e.click) };
  for (const [, id] of html.matchAll(/ id="([^"]+)"/g)) element(id);
  h.said = (id) => inside(h.elements[id]).map((e) => e.textContent).filter(Boolean);
  h.button = (id, label) => inside(h.elements[id]).find((e) => e.label === label);
  // answer is the extension's to the last question of the page.
  h.answer = (state, n = h.posted.at(-1).n) => h.on.message({ source: h.window.window, origin: SERVER, data: { to: 'page', n, state } });
  class Clock extends Date {
    constructor(...given) { super(...(given.length ? given : [h.now])); }
    static now() { return h.now; }
  }
  h.window = vm.createContext({
    document: h.document, location: h.location, URLSearchParams, Date: Clock,
    history: { replaceState: (_state, _title, url) => { h.went.push(url); h.location.hash = ''; } },
    addEventListener: (name, fn) => { h.on[name] = fn; },
    setTimeout: (fn, ms) => h.timers.push({ fn, ms }), clearTimeout: (id) => { if (id) h.timers[id - 1].fn = () => {}; },
    setInterval: (fn) => h.polls.push(fn), postMessage: (data, to) => { assert.equal(to, SERVER); h.posted.push(structuredClone(data)); },
  });
  h.window.window = vm.runInContext('globalThis', h.window);
  vm.runInContext(fs.readFileSync(path.join(page, 'page.js'), 'utf8'), h.window);
  return h;
}

test('the page of a link takes the code out of the address and offers it to the popup alone', async () => {
  const { offered } = await load('tab.js');
  const until = Date.UTC(2030, 0, 1, 12, 10) / 1000;
  const h = linkPage(`#browser-link=K7QD-M2XR&name=account+3&until=${until}`);
  assert.deepEqual(h.went, ['/browser-link']);
  assert.equal(h.elements.code.textContent, 'K7QD-M2XR');
  assert.deepEqual([h.elements.ready.hidden, h.elements.none.hidden], [false, true]);
  const tab = (url, title = h.document.title) => ({ id: 7, url, title });
  assert.deepEqual({ ...offered(tab(`${SERVER}/browser-link`), SERVER) }, { code: 'K7QD-M2XR', name: 'account 3' });
  for (const other of ['https://app.example.com/browser-link', `${SERVER}/ui/`, `${SERVER}/browser-link/more`, `${SERVER}.example.net/browser-link`, 'chrome://newtab/', undefined]) {
    assert.equal(offered(tab(other), SERVER), null, String(other));
  }
  assert.equal(offered(tab(`${SERVER}/browser-link`), ''), null, 'a copy that does not know its AutoAR');
  assert.equal(offered(undefined, SERVER), null);
  for (const title of ['AutoAR Browser Link', 'AutoAR Browser Link K7QD-M2XR ', 'K7QD-M2XR attacker', undefined]) {
    assert.equal(offered({ id: 7, url: `${SERVER}/browser-link`, title }, SERVER), null, String(title));
  }

  // The next link in the same tab, and the end of a code.
  h.location.hash = `#browser-link=abcd-efgh&until=${until}`;
  h.on.hashchange();
  assert.deepEqual({ ...offered(tab(`${SERVER}/browser-link`), SERVER) }, { code: 'ABCD-EFGH', name: 'attacker' });
  assert.equal(h.timers.at(-1).ms, 600_000);
  h.timers.at(-1).fn();
  assert.equal(h.document.title, 'AutoAR Browser Link');
  assert.match(h.elements.none.textContent, /has run out/);
  assert.deepEqual([h.elements.ready.hidden, h.elements.none.hidden], [true, false]);
});

test('the page of a link without a code that works offers nothing', () => {
  for (const [hash, says] of [['', /no code here/], ['#browser-link=', /no code here/], ['#browser-link=<b>x</b>&until=1893499200', /no code here/],
    ['#browser-link=K7QD-M2XR&until=1', /has run out/], ['#browser-link=K7QD-M2XR', /has run out/], ['#browser-link=K7QD-M2XR&until=soon', /has run out/]]) {
    const h = linkPage(hash);
    assert.equal(h.document.title, 'AutoAR Browser Link', hash);
    assert.match(h.elements.none.textContent, says, hash);
    assert.equal(h.location.hash, '');
  }
  const long = linkPage(`#browser-link=K7QD-M2XR&until=1893499800&name=${'n'.repeat(90)}`);
  assert.equal(long.document.title.length, 'AutoAR Browser Link K7QD-M2XR '.length + 40);
  const code = ['page.js', 'index.html'].map((f) => fs.readFileSync(path.join(dir, '../page', f), 'utf8')).join('\n');
  assert.doesNotMatch(code, /innerHTML|\beval\(|fetch\(|localStorage|https?:\/\/| — |style="/);
  assert.ok(!code.includes('<script>'), 'scripts come from files only');
});

// The popup itself, with a pretended document: it fills the form from the page and connects nothing.
test('the popup fills in the code of the page once, and only the person connects', async () => {
  const html = fs.readFileSync(path.join(dir, 'popup.html'), 'utf8');
  const elements = {};
  const element = (id) => {
    assert.ok(html.includes(`id="${id}"`), `the popup has no ${id}`);
    return (elements[id] ??= { id, value: '', textContent: '', hidden: false, disabled: false, on: {}, classList: { toggle() {} }, setAttribute() {}, replaceChildren() {},
      addEventListener(name, fn) { this.on[name] = fn; }, focus() { h.focus = id; } });
  };
  const h = { asked: [], link: null, focus: '', polls: [] };
  const was = { document: globalThis.document, setInterval: globalThis.setInterval, chrome: globalThis.chrome };
  globalThis.document = { getElementById: element, createElement: () => element('sites') };
  globalThis.setInterval = (fn) => { h.polls.push(fn); };
  globalThis.chrome = {
    tabs: { query: async () => [{ id: 7, url: `${SERVER}/browser-link`, title: 'AutoAR Browser Link K7QD-M2XR victim' }] },
    runtime: { sendMessage: async (message) => {
      h.asked.push(message.type);
      return { link: h.link, server: SERVER, sites: [], notice: '', error: '', recording: { tabId: null }, tab: { host: 'autoar.example.com', own: true, origin: '' } };
    } },
  };
  try {
    await load('popup.js', `?popup${++runs}`);
    assert.deepEqual([elements.code.value, elements.name.value, elements['connect-button'].disabled, h.focus], ['K7QD-M2XR', 'victim', false, 'connect-button']);
    assert.deepEqual(h.asked, ['state', 'refresh'], 'nothing connects by itself');
    elements.code.value = 'typed';
    await h.polls[0]();
    assert.equal(elements.code.value, 'typed', 'what the person types stays');
  } finally {
    Object.assign(globalThis, was);
  }
});

// tabOf pretends a tab for the driver. What its functions in the page say comes from pages: the
// look of an address, and what aiming at an element or taking it gives.
function tabOf(pages, at) {
  const h = { at, sent: [], aimed: {}, taken: {}, frame: false, on: () => {}, pages: (other) => { pages = other; } };
  h.command = async ({ tabId }, method, params = {}) => {
    h.sent.push([method, params]);
    if (method === 'Page.getFrameTree') return { frameTree: { frame: { id: 'main', url: h.at } } };
    if (method === 'Page.createIsolatedWorld') return { executionContextId: 9 };
    if (method === 'Page.navigate') {
      if (params.url.includes('dead')) return { errorText: 'net::ERR_NAME_NOT_RESOLVED' };
      h.at = pages[params.url]?.goesTo ?? params.url;
      h.on({ tabId }, 'Page.frameStartedLoading', { frameId: 'main' });
      h.on({ tabId }, 'Page.frameStoppedLoading', { frameId: 'main' });
    }
    if (method === 'Page.getNavigationHistory') return { currentIndex: 1, entries: [{ id: 4, url: h.before }, { id: 5, url: h.at }] };
    if (method === 'Page.captureScreenshot') return { data: 'x'.repeat(h.picture ?? 2_000) };
    if (method !== 'Runtime.evaluate') return {};
    assert.equal(params.contextId, 9, 'never in the page’s own world');
    const args = JSON.parse(/\.\.\.(\[.*\])\)$/s.exec(params.expression)[1]);
    let value = { url: h.at, title: 'A page', text: 'Hello', checks: [], elements: [], limits: args, ...pages[h.at] };
    if (/^\(\(ref\)/.test(params.expression)) value = h.aimed[args[0]] ?? 'none';
    if (/^\(\(ref, text\)/.test(params.expression)) value = h.taken[args[0]] ?? 'none';
    if (/^\(\(\) =>/.test(params.expression)) value = /activeElement/.test(params.expression) ? h.frame : false;
    return { result: { value } };
  };
  return h;
}

test('the driver works in its tab with real input, on hosts in scope only', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const { createDriver } = await load('driver.js');
  const scope = { covers: (host) => (host.endsWith('shop.example') ? host : ''), isOwn: (url) => new URL(url).origin === SERVER };
  const h = tabOf({ 'https://shop.example/captcha': { checks: ['reCAPTCHA'] }, 'https://shop.example/out': { goesTo: 'https://other.example/' } }, 'about:blank');
  const d = createDriver({ debugger: { attach: async () => {}, sendCommand: h.command } }, 5, scope);
  h.on = d.onEvent;
  await d.attach();
  const run = async (step) => {
    h.sent.length = 0;
    const done = d.run(step);
    for (let i = 0; i < 400; i++) {
      await new Promise((r) => setImmediate(r));
      t.mock.timers.tick(100);
    }
    return done;
  };
  const input = () => h.sent.filter(([m]) => m.startsWith('Input.')).map(([m, p]) => [m.slice(6), p.type ?? p.text, p.key ?? p.x].filter((v) => v !== undefined));

  assert.match((await run({ do: 'read' })).error, /outside the hunt’s scope/);
  for (const url of ['https://other.example/', `${SERVER}/ui/`, 'file:///etc/passwd', 'chrome://settings/', 'nonsense']) {
    assert.match((await run({ do: 'goto', url })).error, /is outside the hunt’s scope/, url);
    assert.ok(!h.sent.some(([m]) => m === 'Page.navigate'), url);
  }
  let r = await run({ do: 'goto', url: 'https://shop.example/' });
  assert.deepEqual([r.host, r.page.url, r.page.limits, r.error], ['shop.example', 'https://shop.example/', [3_000, 120], undefined]);
  assert.deepEqual((await run({ do: 'read' })).page.limits, [12_000, 300]);
  assert.match((await run({ do: 'goto', url: 'https://dead.shop.example/' })).error, /ERR_NAME_NOT_RESOLVED/);

  h.aimed = { 1: { x: 30, y: 20 }, 2: 'frame' };
  h.taken = { 1: 'type', 2: 'set', 3: 'file', 4: 'choice' };
  await run({ do: 'click', ref: 1, on: 'shop.example' });
  assert.deepEqual(input(), [['dispatchMouseEvent', 'mouseMoved', 30], ['dispatchMouseEvent', 'mousePressed', 30], ['dispatchMouseEvent', 'mouseReleased', 30]]);
  await run({ do: 'fill', ref: 1, text: 'victim' });
  assert.deepEqual(input(), [['insertText', 'victim']]);
  await run({ do: 'fill', ref: 1, text: '' });
  assert.deepEqual(input(), [['dispatchKeyEvent', 'keyDown', 'Backspace'], ['dispatchKeyEvent', 'keyUp', 'Backspace']]);
  await run({ do: 'key', key: 'Enter' });
  assert.deepEqual(input(), [['dispatchKeyEvent', 'keyDown', 'Enter'], ['dispatchKeyEvent', 'keyUp', 'Enter']]);
  for (const [step, why] of [[{ do: 'click', ref: 2 }, /Only the person can use it/], [{ do: 'click', ref: 7 }, /no such element/], [{ do: 'fill', ref: 3, text: 'x' }, /choose a file/],
    [{ do: 'fill', ref: 4, text: 'x' }, /no such option/], [{ do: 'key', key: 'constructor' }, /The keys are Enter/], [{ do: 'dance' }, /does not know this step/], [{ do: 'click', ref: 1, on: 'www.shop.example' }, /is on shop\.example now/]]) {
    const refused = await run(step);
    assert.match(refused.error, why);
    assert.deepEqual([refused.host, refused.page, input()], ['shop.example', undefined, []], JSON.stringify(step));
  }
  h.frame = true;
  assert.match((await run({ do: 'key', key: 'Enter' })).error, /as a CAPTCHA does/);
  assert.deepEqual(input(), [], 'no key goes into a frame');

  assert.deepEqual((await run({ do: 'goto', url: 'https://shop.example/captcha' })).page.checks, ['reCAPTCHA']);
  assert.equal((await run({ do: 'screenshot' })).screenshot.length, 2_000);
  h.picture = 3_000_000;
  assert.match((await run({ do: 'screenshot' })).error, /too large/);
  h.before = 'https://other.example/';
  assert.match((await run({ do: 'back' })).error, /no page in scope to go back to/);
  assert.match((await run({ do: 'forward' })).error, /no page in scope to go forward to/);
  await run({ do: 'hover', ref: 1 });
  assert.deepEqual(input(), [['dispatchMouseEvent', 'mouseMoved', 30]]);

  // Cloudflare's page before a site: most browsers get through by themselves, and nobody is asked.
  const wall = 'https://shop.example/wall';
  let looks = 0;
  const pages = { get [wall]() { return ++looks < 4 ? { checks: ['Cloudflare'], passes: true } : { checks: [], passes: false, text: 'Sign in' }; } };
  h.pages(pages);
  r = await run({ do: 'goto', url: wall });
  assert.deepEqual([r.page.checks, r.page.text, r.page.passes], [[], 'Sign in', undefined]);
  h.pages({ [wall]: { checks: ['Cloudflare'], passes: true } });
  r = await run({ do: 'goto', url: wall });
  assert.deepEqual([r.page.checks, r.page.passes], [['Cloudflare'], undefined], 'this one stays');
  h.pages({ 'https://shop.example/out': { goesTo: 'https://other.example/' } });

  // A page that leads out of the scope: nothing of it is told, and goto leads back.
  r = await run({ do: 'goto', url: 'https://shop.example/out' });
  assert.deepEqual([r.host, r.page], [undefined, undefined]);
  assert.match(r.error, /outside the hunt’s scope now/);
  assert.match((await run({ do: 'screenshot' })).error, /outside the hunt’s scope now/);
  assert.ok(!h.sent.some(([m]) => m === 'Page.captureScreenshot'));
  assert.equal((await run({ do: 'goto', url: 'https://shop.example/' })).host, 'shop.example');

  // What the page asks: no, unless the step says yes. Between two steps it waits.
  const ask = (type) => d.onEvent({ tabId: 5 }, 'Page.javascriptDialogOpening', { type, message: 'Delete it?' });
  const answers = () => h.sent.filter(([m]) => m === 'Page.handleJavaScriptDialog').map(([, p]) => p.accept);
  ask('confirm');
  assert.deepEqual(answers(), []);
  r = await run({ do: 'read' });
  assert.deepEqual([r.dialogs, answers()], [[{ type: 'confirm', message: 'Delete it?' }], [false]]);
  ask('confirm');
  await run({ do: 'click', ref: 1, accept: true });
  assert.deepEqual(answers(), [true]);
  ask('alert');
  await run({ do: 'read' });
  assert.deepEqual(answers(), [true]);
});

// lending starts a linked browser whose hunt has steps: give() hands the worker the next one.
async function lending(t, more = {}) {
  const h = await browser(t, more);
  const waiting = [];
  h.opened = [];
  h.closed = [];
  h.attached = [];
  h.pages = {};
  const tabs = {};
  h.windows = [];
  h.groups = {};
  h.front = [];
  h.shut = {}; // tabId -> frames of another extension, or true for a page that stays closed
  h.add = (id, url, more) => { tabs[id] = Object.assign(tabOf(h.pages, url), more); };
  h.chrome.tabs.create = async ({ url, active, windowId }) => {
    if (!h.windows.includes(windowId)) throw new Error('No window with id');
    const id = 100 + h.opened.length;
    h.opened.push({ id, active, windowId });
    h.add(id, url, { windowId });
    return { id };
  };
  h.chrome.windows = {
    create: async ({ url, focused }) => {
      const id = 50 + h.windows.length;
      h.windows.push(id);
      return { id, tabs: [await h.chrome.tabs.create({ url, active: focused, windowId: id })] };
    },
    update: async (id, how) => { h.front.push({ window: id, ...how }); },
  };
  h.chrome.tabs.get = async (id) => { if (!tabs[id]) throw new Error('No tab with id'); return { id }; };
  h.chrome.tabs.remove = async (id) => { delete tabs[id]; h.closed.push(id); };
  h.chrome.tabs.update = async (id, { url, active }) => {
    if (active) h.front.push({ tab: id });
    if (url) Object.assign(tabs[id], { at: url }) && delete h.shut[id];
    return { windowId: tabs[id].windowId };
  };
  h.chrome.tabs.query = async () => Object.entries(tabs).map(([id, tab]) => ({ id: Number(id), ...(covered(h.origins, tab.at.replace('about:blank', 'https://blank/')) && { url: tab.at, title: 'A page' }) }));
  h.chrome.tabs.group = async ({ tabIds, groupId = 900 }) => { (h.groups[groupId] ??= []).push(tabIds); return groupId; };
  h.chrome.tabGroups = { update: async (id, how) => { h.groups.name = how.title; } };
  const closed = 'Cannot access a chrome-extension:// URL of different extension';
  h.chrome.debugger.getTargets = async () => Object.entries(tabs).map(([id, tab]) => ({ type: 'page', tabId: Number(id), url: tab.at }));
  h.chrome.debugger.attach = async ({ tabId }) => {
    if (h.shut[tabId]) throw new Error(closed);
    h.attached.push(tabId);
  };
  // As Chrome does when a frame of another extension comes: the debugger is sent away.
  h.shuts = async (tabId, how = 1) => {
    h.shut[tabId] = how;
    h.attached = h.attached.filter((id) => id !== tabId);
    await h.on.detach({ tabId }, 'target_closed');
  };
  h.chrome.scripting.executeScript = async ({ target: { tabId }, func }) => {
    if (!h.origins.includes('*://*/*')) throw new Error('Cannot access contents of the page.');
    assert.equal(func.name, 'empty');
    h.injected.push(tabId);
    if (h.shut[tabId] !== true) delete h.shut[tabId];
  };
  h.chrome.debugger.detach = async ({ tabId }) => { h.attached = h.attached.filter((id) => id !== tabId); };
  h.chrome.debugger.sendCommand = async (target, method, params) => {
    if (method === 'Network.getResponseBody') return h.body;
    const tab = tabs[target.tabId];
    if (!tab) throw new Error('No tab with given id');
    if (!h.attached.includes(target.tabId)) throw new Error(`Debugger is not attached to the tab with id: ${target.tabId}.`);
    tab.on = (...args) => h.on.debug(...args);
    return tab.command(target, method, params);
  };
  h.tab = tabs;
  const { fetch } = globalThis;
  globalThis.fetch = async (url, init) => {
    if (!url.endsWith('/api/browser-link/drive') || init.method !== 'POST' || h.answers['POST /drive']) return fetch(url, init);
    h.polls = (h.polls ?? 0) + 1;
    const step = await new Promise((done) => waiting.push(done));
    return { ok: true, status: 200, json: async () => ({ step }) };
  };
  let n = 0;
  h.give = async (step) => {
    waiting.shift()(step && { id: ++n, work: 7, ...step });
    for (let i = 0; i < 30; i++) await h.tick(100);
  };
  h.done = () => h.calls.filter((c) => c.path === '/drive/done').map((c) => c.body);
  return h;
}

test('a lent browser: each work has its own tab in the back, its requests are recorded, and the switch ends it', async (t) => {
  const h = await lending(t);
  assert.deepEqual([(await h.send('state')).driven.on, h.badge], [false, '']);
  await h.send('lend');
  await settle();
  assert.deepEqual([(await h.send('state')).driven.on, h.badge, h.polls, h.alarms.drive], [true, 'AI', 1, { periodInMinutes: 0.5 }]);

  await h.give({ do: 'read' });
  assert.match(h.done().at(-1).error, /no tab open/);
  await h.give({ do: 'goto', url: 'https://app.example.com/orders' });
  assert.deepEqual(h.opened, [{ id: 100, active: false, windowId: 50 }]);
  assert.deepEqual([h.done().at(-1).id, h.done().at(-1).host, h.done().at(-1).page.url], [2, 'app.example.com', 'https://app.example.com/orders']);
  await h.give({ do: 'goto', url: 'https://app.example.org/', work: 8 });
  assert.equal(h.done().at(-1).host, 'app.example.org');
  assert.deepEqual([h.opened.length, h.tab[100].at, h.attached], [2, 'https://app.example.com/orders', [100, 101]]);
  assert.deepEqual([h.windows, h.groups], [[50], { 900: [100, 101], name: 'AutoAR: Acme' }], 'one window for the AutoAi run, with its name');
  assert.match((await h.send('record', { tabId: 100, url: 'https://app.example.com/' })).error, /a tab of the AutoAi run/);

  const sees = (tabId, id, url) => {
    for (const [method, params] of [['requestWillBeSent', { request: { method: 'GET', url, headers: {} } }], ['responseReceived', { response: { status: 200, headers: {} } }], ['loadingFinished', {}]]) {
      h.on.debug({ tabId }, `Network.${method}`, { requestId: id, ...params });
    }
  };
  sees(100, 'a', 'https://app.example.com/api/orders');
  sees(100, 'b', 'https://cdn.example.net/x.js');
  sees(55, 'c', 'https://app.example.com/of-the-person');
  await settle();
  await h.tick(3_000);
  assert.deepEqual(h.sent().map((x) => x.url), ['https://app.example.com/api/orders']);
  await h.tick(20_000);
  assert.deepEqual(h.attached, [], 'a tab at rest has no debugger');
  await h.give({ do: 'read' });
  assert.deepEqual([h.done().at(-1).host, h.attached], ['app.example.com', [100]]);

  // A check for people: the badge calls the person, whose tab it stays.
  h.pages['https://app.example.com/login'] = { checks: ['hCaptcha'] };
  await h.give({ do: 'goto', url: 'https://app.example.com/login' });
  let { driven } = await h.send('state');
  assert.deepEqual([driven.waits, driven.tabs, h.badge], [[{ host: 'app.example.com', check: 'hCaptcha' }], 2, '!']);
  assert.deepEqual([h.front.splice(0), h.done().at(-1).shown], [[{ tab: 100 }, { window: 50, drawAttention: true }], 'AutoAR: Acme'], 'it is easy to find');
  await h.give({ do: 'read' });
  assert.deepEqual(h.front, [], 'but comes to the front only once');
  await h.send('reveal');
  assert.deepEqual(h.front, [{ tab: 100 }, { window: 50, focused: true }]);
  for (let work = 20; work < 27; work++) await h.give({ do: 'goto', url: 'https://app.example.com/', work });
  assert.deepEqual(h.closed, [101], 'the oldest one makes room, not the one that waits');
  h.tab[102].command = () => new Promise(() => {});
  await h.give({ do: 'read', work: 20 });
  await h.give({ do: 'goto', url: 'https://app.example.com/', work: 30 });
  assert.deepEqual(h.closed, [101, 103], 'nor one that is at work');
  await h.give({ do: 'close', work: 22 });
  assert.deepEqual([h.closed, h.done().at(-1).error], [[101, 103, 104], undefined]);
  await h.tick(30_000);
  assert.match(h.done().at(-1).error, /did not answer within 30 seconds/);
  assert.ok(!h.attached.includes(102));
  await h.give({ do: 'read', work: 20 });
  assert.ok(h.attached.includes(102), 'it is tried again');
  h.chrome.tabs.remove(100);
  await h.give({ do: 'read' });
  assert.match(h.done().at(-1).error, /no tab open/);

  h.calls.length = 0;
  const { polls } = h;
  await h.send('take back');
  ({ driven } = await h.send('state'));
  assert.deepEqual([driven.on, driven.tabs, h.attached, h.badge, h.alarms.drive], [false, 0, [], '', undefined]);
  assert.deepEqual(h.calls.map((c) => c.method + c.path), ['DELETE/drive']);
  await h.give({ do: 'goto', url: 'https://app.example.com/' });
  assert.deepEqual([h.done(), h.polls], [[], polls], 'a step that came too late is not done');
});

test('a lent browser: a check for people calls the person once with a notification, and a click on it opens the tab', async (t) => {
  const h = await lending(t);
  await h.send('lend');
  await settle();
  const [login, pay] = ['https://app.example.com/login', 'https://app.example.com/pay'];
  h.pages[login] = { checks: ['Cloudflare'] };
  h.pages[pay] = { checks: ['hCaptcha'] };
  await h.give({ do: 'goto', url: 'https://app.example.com/' });
  assert.deepEqual(h.notices, []);
  await h.give({ do: 'goto', url: login });
  await h.give({ do: 'read' });
  await h.give({ do: 'show' });
  assert.deepEqual(h.notices, [['waits-100', 'Cloudflare on app.example.com. Click here to open the tab, and solve it there.']]);
  const { title, contextMessage, requireInteraction, iconUrl } = h.shown['waits-100'];
  assert.deepEqual([title, contextMessage, requireInteraction], ['AutoAR needs you', 'Acme', true]);
  assert.ok(fs.existsSync(path.join(dir, iconUrl)));
  h.front.length = 0;
  await h.on.notice('of-another');
  await h.on.notice('waits-100');
  assert.deepEqual([h.front, h.shown], [[{ tab: 100 }, { window: 50, focused: true }], {}]);

  await h.give({ do: 'goto', url: pay });
  assert.deepEqual([h.notices.length, Object.keys(h.shown)], [2, ['waits-100']], 'another check is news');
  h.pages[pay] = {}; // solved
  await h.give({ do: 'read' });
  assert.deepEqual([h.notices.length, h.shown], [2, {}]);
  await h.give({ do: 'goto', url: login });
  await h.give({ do: 'goto', url: login, work: 8 });
  assert.deepEqual(Object.keys(h.shown), ['waits-100', 'waits-101']);
  await h.give({ do: 'close', work: 8 });
  assert.deepEqual(Object.keys(h.shown), ['waits-100']);
  await h.send('take back');
  assert.deepEqual(h.shown, {}, 'nothing waits when the browser is not lent');
  await h.on.notice('waits-101'); // its tab is closed
});

test('a lent browser: closing Chrome’s bar takes it back, trouble is tried again, and it goes on after a restart', async (t) => {
  let h = await lending(t);
  await h.send('lend');
  await settle();
  await h.give({ do: 'goto', url: 'https://app.example.com/', work: 8 });
  h.windows = []; // the person closes it
  await h.give({ do: 'goto', url: 'https://app.example.com/' });
  assert.deepEqual([h.done().at(-1).host, h.windows.length], ['app.example.com', 1], 'then it makes another one');
  await h.on.detach({ tabId: 101 }, 'target_closed');
  assert.equal((await h.send('state')).driven.on, true);
  await h.give({ do: 'read' });
  await h.on.detach({ tabId: 55 }, 'canceled_by_user');
  assert.equal((await h.send('state')).driven.on, true, 'the bar of another tab');
  await h.on.detach({ tabId: 101 }, 'canceled_by_user');
  await settle();
  assert.equal((await h.send('state')).driven.on, false);

  t.mock.timers.reset();
  h = await lending(t);
  h.answers['POST /drive'] = 'offline';
  await h.send('lend');
  await settle();
  assert.deepEqual([(await h.send('state')).driven.error, h.badge], ['AutoAR cannot be reached.', '!']);
  delete h.answers['POST /drive'];
  await h.tick(5_000);
  await h.give(null);
  assert.deepEqual([(await h.send('state')).driven.error, h.badge, h.polls], ['', 'AI', 2]);
  h.answers['POST /drive'] = { status: 401, body: {} };
  await h.give(null);
  const { driven, link } = await h.send('state');
  assert.deepEqual([driven.on, link], [false, null], 'the end of the link is the end of it');
  assert.equal((await h.send('lend')).error, 'This browser is not linked to an AutoAi run.');

  t.mock.timers.reset();
  h = await browser(t, { lent: true });
  assert.ok(h.calls.some((c) => c.method + c.path === 'POST/drive'), 'Chrome was closed');
  assert.equal((await h.send('state')).driven.on, true);
});

test('a lent browser: a page with a frame of another extension is opened again, and nothing is done twice', async (t) => {
  let h = await lending(t, { origins: [`${SERVER}/*`, '*://*/*'] });
  await h.send('lend');
  await settle();
  const last = () => h.done().at(-1);
  await h.give({ do: 'goto', url: 'https://app.example.com/login' });
  await h.shuts(100);
  await h.give({ do: 'read' });
  assert.deepEqual([last().error, last().page.url, h.injected.includes(100)], [undefined, 'https://app.example.com/login', true]);

  // The frame comes with what the step does: a click, and then a page that goto opens.
  const tab = h.tab[100];
  const { command } = tab;
  let clicks = 0;
  tab.aimed = { 1: { x: 3, y: 4 } };
  tab.command = async (target, method, params) => {
    if (params?.type === 'mouseReleased') {
      clicks += 1;
      await h.shuts(100);
    }
    return command(target, method, params);
  };
  await h.give({ do: 'click', ref: 1 });
  assert.deepEqual([last().error, last().page.url, clicks], [undefined, 'https://app.example.com/login', 1]);
  let opened = 0;
  tab.command = async (target, method, params) => {
    const answer = await command(target, method, params);
    if (method === 'Page.navigate' && ++opened) await h.shuts(100);
    return answer;
  };
  await h.give({ do: 'goto', url: 'https://app.example.com/other' });
  assert.deepEqual([last().error, last().page.url, opened], [undefined, 'https://app.example.com/other', 1]);
  tab.command = command;

  // A menu that opens when the page gets the focus: it gets the focus only once.
  const focus = () => tab.sent.filter(([method]) => method === 'Emulation.setFocusEmulationEnabled').length;
  await h.give({ do: 'goto', url: 'https://app.example.com/new', new_tab: true });
  await h.give({ do: 'close' });
  tab.sent.length = 0;
  await h.shuts(100);
  tab.command = async (target, method, params) => {
    const answer = await command(target, method, params);
    if (method === 'Emulation.setFocusEmulationEnabled') await h.shuts(100);
    return answer;
  };
  await h.give({ do: 'read' });
  assert.deepEqual([last().error, last().page.url, focus()], [undefined, 'https://app.example.com/other', 0]);
  tab.command = command;

  // A page that stays closed, such as a PDF: it says so, and goto gets away from it.
  await h.shuts(100, true);
  await h.give({ do: 'read' });
  assert.match(last().error, /^Chrome lets nobody into this page: it is a PDF/);
  await h.give({ do: 'goto', url: 'https://app.example.com/next' });
  assert.deepEqual([last().error, last().page.url, h.opened.length], [undefined, 'https://app.example.com/next', 2]);

  t.mock.timers.reset();
  h = await lending(t); // lent before the extension asked for all sites
  await h.send('lend');
  await settle();
  await h.give({ do: 'goto', url: 'https://app.example.com/login' });
  await h.shuts(100);
  await h.give({ do: 'read' });
  assert.match(last().error, /off and on again once, and to allow all sites/);
  await h.give({ do: 'tabs' });
  assert.match(last().error, /allow all sites/);
  assert.equal((await h.send('state')).driven.all, false);
});

test('a lent browser: a work can have several tabs, those that a page opens and one of the person’s', async (t) => {
  const h = await lending(t, { origins: [`${SERVER}/*`, '*://*/*'] });
  h.add(7, 'https://app.example.com/of-the-person');
  h.add(8, 'https://bank.example.net/');
  h.add(9, `${SERVER}/ui/`);
  await h.send('lend');
  await settle();
  const last = () => h.done().at(-1);
  const urls = () => last().tabs.map((x) => [x.tab, x.yours, x.here]);
  await h.give({ do: 'goto', url: 'https://app.example.com/a' });
  await h.give({ do: 'goto', url: 'https://app.example.com/b', new_tab: true });
  await h.give({ do: 'goto', url: 'https://app.example.org/', work: 8 });
  await h.give({ do: 'tabs' });
  assert.deepEqual([urls(), last().outside], [[[7, false, false], [100, true, false], [101, true, true]], 0], 'none outside the scope, of AutoAR or of another work');

  // A page opens one in scope and one elsewhere: the next answer says so.
  h.tab[101].aimed = { 1: { x: 3, y: 4 } };
  const { command } = h.tab[101];
  h.tab[101].command = async (target, method, params) => {
    if (params?.type === 'mouseReleased') {
      h.add(200, 'https://app.example.com/popup');
      h.add(201, 'https://sso.example.net/');
      for (const id of [200, 201]) await h.on.opened({ id, openerTabId: 101 });
      await h.on.opened({ id: 202, openerTabId: 7 });
    }
    return command(target, method, params);
  };
  await h.give({ do: 'click', ref: 1 });
  assert.deepEqual([last().page.url, urls().at(-1), last().outside], ['https://app.example.com/b', [200, true, false], 1]);
  await h.give({ do: 'read' });
  assert.equal(last().tabs, undefined, 'said once');
  await h.give({ do: 'switch', tab: 200 });
  assert.equal(last().page.url, 'https://app.example.com/popup');
  await h.give({ do: 'close' });
  assert.deepEqual(h.closed, [200]);
  await h.give({ do: 'read' });
  assert.equal(last().page.url, 'https://app.example.com/b', 'back in the one before');
  for (const tab of [8, 9, 102, 201, 999, undefined]) {
    await h.give({ do: 'switch', tab });
    assert.match(last().error, /no such tab for you/, String(tab));
  }

  // The person's tab: it is used as it is, goto leaves it alone, and it is never closed.
  await h.give({ do: 'switch', tab: 7 });
  assert.equal(last().page.url, 'https://app.example.com/of-the-person');
  await h.give({ do: 'switch', tab: 7, work: 8 });
  assert.match(last().error, /no such tab for you/, 'one work at a time');
  await h.give({ do: 'goto', url: 'https://app.example.com/c' });
  assert.deepEqual([h.tab[7].at, last().page.url], ['https://app.example.com/of-the-person', 'https://app.example.com/c']);
  await h.give({ do: 'switch', tab: 7 });
  await h.give({ do: 'close' });
  assert.ok(h.tab[7] && !h.closed.includes(7));
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  await h.give({ do: 'switch', tab: 7 });
  assert.match(last().error, /The person records this tab/);
  h.front.length = 0;
  await h.give({ do: 'show' });
  assert.deepEqual([h.front.length, last().shown], [2, 'AutoAR: Acme']);
  const { tabs } = (await h.send('state')).driven;
  await h.on.closed(100);
  assert.equal((await h.send('state')).driven.tabs, tabs - 1);
});

test('the frames of other extensions are emptied, also in closed parts of the page, and stay empty', async () => {
  const { emptyFrames } = await load('frames.js');
  const el = (localName, src = '', kids = [], root) => ({ localName, src, kids, root, nodeType: 1, get inside() { return this.kids.flatMap((k) => [k, ...k.inside]); }, querySelectorAll() { return this.inside; } });
  const watched = [];
  const own = el('iframe', 'https://app.example.com/frame');
  const deep = el('iframe', 'chrome-extension://other/menu.html');
  const drawing = { ...el('svg'), nodeType: 1, svg: true, querySelectorAll: () => [] };
  const page = el('html', '', [drawing, el('div', '', [own, el('iframe', 'chrome-extension://other/a.html')]), el('pw-menu', '', [], el('root', '', [deep]))]);
  const world = {
    document: page, Node: { ELEMENT_NODE: 1 }, HTMLElement: { [Symbol.hasInstance]: (of) => !of.svg },
    chrome: { dom: { openOrClosedShadowRoot: (of) => { if (of.svg) throw new TypeError('Value must be an instance of HTMLElement.'); return of.root ?? null; } } },
    MutationObserver: class { constructor(on) { this.on = on; } observe(root) { watched.push([root, this.on]); } },
  };
  vm.createContext(world);
  const chrome = { scripting: { executeScript: async ({ target, func }) => {
    assert.deepEqual(target, { tabId: 7, allFrames: true });
    vm.runInContext(`(${func})()`, world);
  } } };
  await emptyFrames(chrome, 7);
  assert.deepEqual([page.kids[1].kids[1].src, deep.src, own.src, watched.length], ['about:blank', 'about:blank', 'https://app.example.com/frame', 2]);
  deep.src = 'chrome-extension://other/menu.html';
  await emptyFrames(chrome, 7);
  assert.deepEqual([deep.src, watched.length], ['about:blank', 2], 'watched once');
  const late = el('iframe', 'chrome-extension://other/late.html');
  watched[0][1]([{ type: 'childList', target: page, addedNodes: [{ nodeType: 3 }, drawing, el('div', '', [late])] }]);
  assert.equal(late.src, 'about:blank');
  for (let i = 0; i < 300; i++) {
    late.src = 'chrome-extension://other/again.html';
    watched[0][1]([{ type: 'attributes', target: late, addedNodes: [] }]);
  }
  assert.equal(late.src, 'chrome-extension://other/again.html', 'it does not fight for ever');
});

test('an agent has a way in only while the person’s switch is on, and only on AutoAR’s own page', async (t) => {
  const page = `${SERVER}/browser-link`;
  const tabs = [{ id: 3, url: page, title: 'AutoAR Browser Link' }, { id: 7, url: 'https://app.example.com/orders?x=1', title: 'Orders' },
    { id: 8, url: 'https://bank.example.net/', title: 'My bank' }, { id: 9, url: 'https://api.example.org/v1', title: '' }, { id: 10 }];
  const h = await browser(t, { tabs });
  assert.deepEqual(h.scripts, []);
  assert.equal(await h.asAgent('state'), null, 'the switch is off');
  assert.equal((await h.send('state')).agents, false);

  await h.press({ type: 'agents' }, ['*://*/*']);
  assert.deepEqual(h.asked.at(-1), { origins: ['*://*/*'] });
  assert.deepEqual(h.scripts, [{ id: 'bridge', js: ['bridge.js'], runAt: 'document_start', matches: [page] }]);
  assert.deepEqual(h.injected, [{ target: { tabId: 3 }, files: ['bridge.js'] }], 'the page that is open already');
  assert.equal((await h.send('state')).agents, true);

  const state = await h.asAgent('state');
  assert.deepEqual(state.tabs, [{ id: 7, host: 'app.example.com', title: 'Orders' }, { id: 9, host: 'api.example.org', title: '/v1' }], 'no tab outside the scope');
  assert.equal(state.here, 3);
  assert.doesNotMatch(JSON.stringify(state), new RegExp(`${TOKEN}|bank`));
  for (const [why, sender] of Object.entries({
    'another page of AutoAR': { url: `${SERVER}/ui/` }, 'another site': { url: 'https://app.example.com/browser-link' }, 'a frame': { frameId: 4 },
    'no tab': { tab: undefined }, 'no address': { url: undefined }, 'another port': { url: 'https://autoar.example.com:8443/browser-link' },
  })) assert.equal(await h.asAgent('state', {}, sender), null, why);
  for (const type of ['go', 'plan', 'refuse', 'agents off', 'toString', '__proto__', undefined]) assert.equal(await h.asAgent(type), null, String(type));

  await h.send('agents off');
  assert.deepEqual(h.scripts, []);
  assert.equal(await h.asAgent('state'), null);
  assert.equal(h.local.data.agents, false);
});

test('the switch counts only with Chrome’s permission, and is there again after an update', async (t) => {
  const refused = await browser(t, { allow: false });
  await refused.press({ type: 'agents' }, ['*://*/*']);
  assert.match((await refused.send('state')).error, /only with the permission/);
  assert.equal((await refused.send('state')).agents, false);
  t.mock.timers.reset();
  const updated = await browser(t, { agents: true, origins: ['*://*/*'] });
  await updated.send('state');
  assert.equal(updated.scripts.length, 1);
  t.mock.timers.reset();
  const taken = await browser(t, { agents: true }); // on Chrome's page of the extension
  assert.equal((await taken.send('state')).agents, false);
  assert.equal(await taken.asAgent('state'), null);
  assert.deepEqual(taken.scripts, []);
});

test('an agent connects, records, keeps a sign-in and disconnects by itself', async (t) => {
  const tabs = [{ id: 7, url: 'https://app.example.com/orders', title: 'Orders' }, { id: 8, url: 'https://bank.example.net/', title: 'My bank' }];
  const h = await browser(t, { linked: false, agents: true, origins: ['*://*/*'], tabs, jar: [cookie('sid', 'a1', 'app.example.com')] });
  assert.equal((await h.asAgent('state')).link, null);
  assert.deepEqual((await h.asAgent('state')).tabs, []);
  let state = await h.asAgent('connect', { code: 'K7QD-M2XR', name: 'victim' });
  assert.deepEqual([state.link.name, state.link.hunt.name, state.error], ['victim', 'Acme', '']);
  assert.deepEqual(h.calls[0].body, { code: 'K7QD-M2XR', name: 'victim', browser: 'Brave 142 on macOS' });

  assert.match((await h.asAgent('record', { tabId: 8 })).error, /left the AutoAi run’s scope/);
  assert.deepEqual(h.commands, []);
  state = await h.asAgent('record', { tabId: 7 });
  assert.deepEqual([state.recording.tabId, state.recording.host, state.error], [7, 'app.example.com', '']);
  assert.equal(h.badge, 'REC');
  h.visit('1', 'https://app.example.com/orders');
  h.visit('2', 'https://bank.example.net/');
  await settle();
  await h.asAgent('stop');
  assert.deepEqual(h.sent().map((x) => x.url), ['https://app.example.com/orders']);
  state = await h.asAgent('record', { tabId: 3 });
  assert.deepEqual([state.recording.tabId, state.recording.host], [3, ''], 'its own tab, before it opens the target there');
  await h.asAgent('stop');

  assert.match((await h.asAgent('keep', { host: 'bank.example.net' })).error, /outside the AutoAi run’s scope/);
  state = await h.asAgent('keep', { host: 'app.example.com' });
  assert.deepEqual(state.sites.map((s) => [s.host, s.cookies]), [['app.example.com', 1]]);
  assert.deepEqual((await h.asAgent('remove', { host: 'app.example.com' })).sites, []);

  // The next code: the old link ends first, and a code that does not work leaves none.
  h.answers['POST /claim'] = { status: 400, body: { error: 'This code does not work any more.' } };
  h.calls.length = 0;
  state = await h.asAgent('connect', { code: 'ABCD-EFGH', name: 'attacker' });
  assert.deepEqual(h.calls.map((c) => c.method + c.path), ['DELETE', 'POST/claim']);
  assert.deepEqual([state.link, state.error], [null, 'This code does not work any more.']);
  assert.deepEqual(h.origins, ['*://*/*'], 'the switch stays on');
});

test('the page shows an agent what the extension says, and one press is one question', async () => {
  const h = linkPage(`#browser-link=K7QD-M2XR&name=victim&until=${Date.UTC(2030, 0, 1, 12, 10) / 1000}`);
  const { elements } = h;
  assert.deepEqual(h.posted, [{ to: 'extension', n: 1, ask: { type: 'refresh' } }]);
  assert.deepEqual([elements.connect.hidden, elements['by-hand'].hidden, elements.linked.hidden], [true, false, true], 'without an answer the person connects');
  const idle = { tabId: null, host: '', ingested: 0, error: '' };
  const back = { on: false, error: '', steps: 0, tabs: 0, waits: [] };
  const empty = { link: null, sites: [], tabs: [], recording: idle, driven: back, error: '', notice: '', here: 3 };
  h.answer(empty);
  assert.deepEqual([elements.connect.hidden, elements['by-hand'].hidden, elements.linked.hidden], [false, true, true]);
  assert.match(elements.status.textContent, /not linked to an AutoAi run yet\. Press Connect/);

  elements.connect.click();
  elements.connect.click();
  assert.deepEqual(h.posted.slice(1), [{ to: 'extension', n: 2, ask: { type: 'connect', code: 'K7QD-M2XR', name: 'victim' } }]);
  assert.equal(elements.connect.disabled, true);
  h.answer({ ...empty, error: 'This code does not work any more.' });
  assert.deepEqual([elements.problem.textContent, elements.connect.disabled, elements.ready.hidden], ['This code does not work any more.', false, false]);

  const linked = { ...empty, link: { name: 'victim', hunt: { name: 'Acme', state: 'running' } }, tabs: [{ id: 7, host: 'app.example.com', title: 'Orders' }],
    sites: [{ host: 'api.example.org', cookies: 2, authorization: true, sent: 5, gone: false, error: '' }] };
  elements.connect.click();
  h.answer(linked);
  assert.equal(elements.status.textContent, 'This browser is linked to Acme as victim. It is running.');
  assert.deepEqual([elements.ready.hidden, elements.linked.hidden, elements.problem.hidden, h.document.title], [true, false, true, 'AutoAR Browser Link'], 'the code is spent');
  assert.deepEqual(h.said('tabs'), ['app.example.com', 'Orders', 'Record']);
  assert.deepEqual(h.said('sites'), ['api.example.org', 'Kept signed in: 2 cookies, Authorization', 'Remove', 'app.example.com', 'Not kept signed in', 'Keep signed in']);
  const keep = h.button('sites', 'Keep app.example.com signed in');
  h.polls[0]();
  h.answer({ ...linked, sites: [{ ...linked.sites[0], sent: 9 }] });
  assert.equal(h.button('sites', 'Keep app.example.com signed in'), keep, 'a poll leaves the buttons where they are');

  for (const [button, ask] of [[keep, { type: 'keep', host: 'app.example.com' }], [h.button('sites', 'Remove the sign-in of api.example.org'), { type: 'remove', host: 'api.example.org' }],
    [h.button('tabs', 'Record the tab app.example.com: Orders'), { type: 'record', tabId: 7 }], [elements.record, { type: 'record', tabId: 3 }], [elements.disconnect, { type: 'disconnect' }]]) {
    button.click();
    assert.deepEqual(h.posted.at(-1).ask, ask);
    h.answer(linked);
  }
  h.answer({ ...linked, recording: { tabId: 7, host: '', ingested: 1, error: '' } });
  assert.deepEqual([elements.recording.textContent, elements.stop.hidden, elements.record.hidden, h.said('tabs')], ['Recording app.example.com: 1 request sent.', false, true, []]);
  h.answer({ ...linked, recording: { tabId: 3, host: '', ingested: 0, error: 'AutoAR cannot be reached.' } });
  assert.deepEqual([elements.recording.textContent, elements.recording.className], ['AutoAR cannot be reached.', 'bad']);
  h.answer({ ...linked, recording: { ...idle, ingested: 4 } });
  assert.equal(elements.recording.textContent, 'The recording has ended: 4 requests sent.');

  assert.match(elements.driven.textContent, /^Off\. .* Use a profile made for testing\.$/);
  assert.deepEqual([elements.lend.hidden, elements['take-back'].hidden], [false, true]);
  elements.lend.click();
  assert.deepEqual(h.posted.at(-1).ask, { type: 'lend' });
  h.answer({ ...linked, driven: { ...back, on: true, steps: 1, tabs: 2 } });
  assert.deepEqual([elements.driven.textContent, elements.lend.hidden, elements['take-back'].hidden], ['On: 2 tabs open, 1 step done.', true, false]);
  elements['take-back'].click();
  assert.deepEqual(h.posted.at(-1).ask, { type: 'take back' });
  h.answer({ ...linked, driven: { ...back, on: true, steps: 1, tabs: 2, waits: [{ host: 'app.example.com', check: 'hCaptcha' }] } });
  assert.match(elements.driven.textContent, /^Waits for a person: hCaptcha on app\.example\.com\. The AutoAi run’s agents do not solve it\.$/);

  // Another window's words, and the end of the switch.
  h.on.message({ source: {}, origin: SERVER, data: { to: 'page', n: 1, state: empty } });
  assert.equal(elements.linked.hidden, false);
  h.answer(null);
  assert.deepEqual([elements.linked.hidden, elements.connect.hidden, elements.status.hidden, elements.none.hidden], [true, true, true, false]);
});

test('the bridge carries only what the page itself says, and an extension that is gone is no answer', async () => {
  const h = { posted: [], asked: [], reply: async () => ({ link: null }) };
  const window = vm.createContext({ location: { origin: SERVER }, postMessage: (data) => h.posted.push(structuredClone(data)), addEventListener: (_name, fn) => { h.on = fn; },
    chrome: { runtime: { sendMessage: (ask) => { h.asked.push(ask); return h.reply(); } } } });
  window.window = vm.runInContext('globalThis', window);
  const code = fs.readFileSync(path.join(dir, 'bridge.js'), 'utf8');
  vm.runInContext(code, window);
  vm.runInContext(code, window);
  assert.deepEqual(h.posted, [{ to: 'page', hello: true }], 'once for a page');
  const data = { to: 'extension', n: 4, ask: { type: 'state' } };
  await h.on({ source: window.window, origin: SERVER, data });
  assert.deepEqual(h.posted.at(-1), { to: 'page', n: 4, state: { link: null } });
  for (const wrong of [{ source: {}, origin: SERVER, data }, { source: window.window, origin: 'https://app.example.com', data }, { source: window.window, origin: SERVER, data: { to: 'page', n: 4 } }, { source: window.window, origin: SERVER, data: null }]) await h.on(wrong);
  assert.equal(h.asked.length, 1);
  h.reply = () => { throw new Error('Extension context invalidated.'); };
  await h.on({ source: window.window, origin: SERVER, data });
  assert.deepEqual(h.posted.at(-1), { to: 'page', n: 4, state: null });
});

test('the switch in the popup asks Chrome for all sites, and gives them back without cutting the link', async () => {
  const elements = {};
  const h = { did: [], agents: false, lent: false, link: { name: 'victim', hunt: { name: 'Acme', state: 'running' } } };
  const element = (id) => (elements[id] ??= { value: '', textContent: '', classList: { toggle() {} }, setAttribute() {}, append() {}, replaceChildren() {}, focus() {}, on: {}, addEventListener(name, fn) { this.on[name] = fn; } });
  const was = { document: globalThis.document, setInterval: globalThis.setInterval, chrome: globalThis.chrome };
  globalThis.document = { getElementById: element, createElement: () => element(`new ${Object.keys(elements).length}`) };
  globalThis.setInterval = () => {};
  const sites = [{ host: 'a.example.com', pattern: '*.example.com' }, { host: 'b.example.com', pattern: '*.example.com' }, { host: 'app.example.org', pattern: 'app.example.org' }];
  globalThis.chrome = {
    tabs: { query: async () => [{ id: 7, url: 'https://a.example.com/' }] },
    permissions: { request: async ({ origins }) => { h.did.push(['request', ...origins]); return true; }, remove: async ({ origins }) => { h.did.push(['remove', ...origins]); } },
    runtime: { sendMessage: async ({ type, action }) => {
      if (!['state', 'refresh', 'plan'].includes(type)) h.did.push([type, action?.type].filter(Boolean));
      if (type === 'go') h[action.type === 'lend' ? 'lent' : 'agents'] = true;
      if (type === 'agents off') h.agents = false;
      if (type === 'take back') h.lent = false;
      return { link: h.link, server: SERVER, sites: h.link ? sites : [], notice: '', error: '', recording: { tabId: null }, driven: { on: h.lent, error: '', steps: 0, tabs: h.lent ? 2 : 0, waits: [], all: h.all !== false }, agents: h.agents, tab: { host: 'a.example.com' } };
    } },
  };
  try {
    await load('popup.js', `?popup${++runs}`);
    const flip = (checked) => elements.agents.on.change({ target: { checked } });
    assert.deepEqual([elements.agents.checked, elements.agents.disabled], [false, false]);
    assert.match(elements['agents-hint'].textContent, /Chrome asks you once, for all sites/);
    await flip(true);
    assert.deepEqual([h.did.splice(0), elements.agents.checked], [[['request', '*://*/*'], ['go', 'agents']], true]);
    await flip(false);
    assert.deepEqual([h.did.splice(0), elements.agents.checked], [[['remove', '*://*/*'], ['request', `${SERVER}/*`, '*://*.example.com/*', '*://app.example.org/*'], ['agents off']], false]);

    // The loan asks for all sites too, and each of the two switches leaves them to the other.
    const lend = (checked) => elements.lend.on.change({ target: { checked } });
    const back = [['remove', '*://*/*'], ['request', `${SERVER}/*`, '*://*.example.com/*', '*://app.example.org/*']];
    await lend(true);
    assert.deepEqual([h.did.splice(0), elements.lend.checked, elements.reveal.hidden], [[['request', '*://*/*'], ['go', 'lend']], true, false]);
    await flip(true);
    await flip(false);
    assert.deepEqual(h.did.splice(0), [['request', '*://*/*'], ['go', 'agents'], ['agents off']]);
    await lend(false);
    assert.deepEqual([h.did.splice(0), elements.reveal.hidden], [[['take back'], ...back], true]);
    await flip(true);
    await lend(true);
    h.did.length = 0;
    await lend(false);
    assert.deepEqual(h.did.splice(0), [['take back']]);
    h.lent = true; // since before it asked for them
    h.all = false;
    await flip(false);
    assert.match(elements['lend-hint'].textContent, /off and on again once/);
    h.lent = false;
    h.did.length = 0;

    h.link = null;
    await flip(true);
    h.did.length = 0;
    await flip(false);
    assert.deepEqual(h.did, [['remove', '*://*/*'], ['agents off']], 'nothing to keep without a link');
  } finally {
    Object.assign(globalThis, was);
  }
});

test('keep signed in: all that the browser sends to the site goes to the hunt at once', async (t) => {
  const jar = [
    cookie('sid', 's1', 'app.example.com', { expirationDate: 1900000000.7 }),
    cookie('parent', 'p1', '.example.com', { httpOnly: false, sameSite: 'no_restriction' }),
    cookie('deep', 'd1', 'app.example.com', { path: '/admin', sameSite: 'unspecified' }),
    cookie('chip', 'c1', 'app.example.com', { partitionKey: { topLevelSite: 'https://example.com' } }),
    cookie('other', 'o1', 'api.example.com'),
    cookie('private', 'x', 'mail.example.net'),
  ];
  const h = await browser(t, { jar });
  await h.press({ type: 'keep', host: 'app.example.com' }, ['*://*.example.com/*']);
  assert.deepEqual(h.asked, [{ origins: ['*://*.example.com/*'] }]);
  assert.equal(h.puts().length, 1);
  const [put] = h.puts();
  assert.equal(put.site, 'app.example.com');
  assert.deepEqual(put.cookies.map((c) => c.name), ['sid', 'parent', 'deep', 'chip']);
  assert.deepEqual(put.cookies[0], {
    name: 'sid', value: 's1', domain: 'app.example.com', host_only: true, path: '/', secure: true, http_only: true, same_site: 'lax', expires: 1900000000,
  });
  assert.deepEqual([put.cookies[1].domain, put.cookies[1].host_only, put.cookies[1].same_site, put.cookies[1].expires], ['example.com', false, 'none', 0]);
  assert.deepEqual(put.authorizations, {});
  assert.equal(put.user_agent, 'UA/1');
  const { sites } = await h.send('state');
  assert.deepEqual([sites[0].host, sites[0].cookies, sites[0].error], ['app.example.com', 4, '']);
  assert.equal(h.badge, '');
});

test('without Chrome’s permission nothing is kept or sent', async (t) => {
  const h = await browser(t, { allow: false });
  await h.press({ type: 'keep', host: 'app.example.com' }, ['*://*.example.com/*']);
  const state = await h.send('state');
  assert.match(state.error, /permission/);
  assert.deepEqual([state.sites, h.calls], [[], []]);
});

const KEPT = { kept: { 'app.example.com': '*.example.com' }, origins: [`${SERVER}/*`, '*://*.example.com/*'] };

test('changed cookies are sent after two quiet seconds and at most every ten', async (t) => {
  const sid = cookie('sid', 's1', 'app.example.com');
  const h = await browser(t, { ...KEPT, jar: [sid] });
  await h.changed(sid);
  await h.tick(1500);
  await h.changed(sid);
  await h.tick(1500);
  assert.equal(h.puts().length, 0, 'not quiet yet');
  await h.tick(500);
  assert.equal(h.puts().length, 1);

  await h.changed(cookie('other', '1', 'api.example.com'));
  await h.tick(20_000);
  assert.equal(h.puts().length, 1, 'not a cookie of the site');

  await h.changed(sid);
  await h.tick(2_000);
  assert.equal(h.puts().length, 2);
  for (let i = 0; i < 20; i++) { // a page that never rests
    await h.changed(sid);
    await h.tick(1_000);
  }
  assert.equal(h.puts().length, 4);
});

test('the alarm reads the scope and every site again', async (t) => {
  const h = await browser(t, { ...KEPT, jar: [cookie('sid', 's1', 'app.example.com')] });
  await h.on.alarm({ name: 'refresh' });
  assert.deepEqual(h.calls.map((c) => `${c.method} ${c.path}`), ['GET ', 'PUT /session']);
  h.answers['GET '] = { status: 200, body: { hunt: { id: 12, name: 'Acme', state: 'running' }, sites: ['app.example.org'] } };
  await h.on.alarm({ name: 'refresh' });
  assert.equal(h.puts().length, 1, 'a site that left the scope is not sent');
  assert.match((await h.send('state')).sites[0].error, /scope/);
  assert.equal(h.badge, '!');
});

test('AutoAR away: a badge, longer and longer waits, and all of it once it is back', async (t) => {
  const sid = cookie('sid', 's1', 'app.example.com');
  const h = await browser(t, { ...KEPT, jar: [sid], answers: { '*': 'offline' } });
  await h.changed(sid);
  await h.tick(2_000);
  assert.equal(h.badge, '!');
  assert.deepEqual(h.alarms.retry, { delayInMinutes: 0.5 });
  await h.changed(sid);
  await h.tick(60_000);
  assert.equal(h.puts().length, 1, 'a change does not get around the wait');
  for (const wait of [1, 2, 4, 5, 5]) {
    await h.on.alarm({ name: 'retry' });
    assert.equal(h.alarms.retry.delayInMinutes, wait);
  }
  delete h.answers['*'];
  await h.on.alarm({ name: 'retry' });
  assert.equal(h.badge, '');
  await h.on.alarm({ name: 'retry' });
  assert.equal(h.puts().length, 7);
});

test('401: the token is forgotten with all sites and permissions, and the popup says so', async (t) => {
  const h = await browser(t, { ...KEPT, jar: [cookie('sid', 's1', 'app.example.com')], answers: { '*': { status: 401, body: { error: 'no' } } } });
  await h.on.alarm({ name: 'refresh' });
  await settle();
  assert.deepEqual([h.local.data.link, h.local.data.sites, h.origins, h.alarms], [null, {}, [], {}]);
  const state = await h.send('state');
  assert.equal(state.link, null);
  assert.match(state.notice, /Connect it with a new code/);
  assert.equal(h.badge, '!');
  const before = h.calls.length;
  await h.changed(cookie('sid', 's2', 'app.example.com'));
  await h.tick(60_000);
  await h.on.alarm({ name: 'refresh' });
  assert.equal(h.calls.length, before);
});

test('the latest Authorization header of the site and its API is sent, one of another host is not', async (t) => {
  const h = await browser(t, { ...KEPT, jar: [cookie('sid', 's1', 'app.example.com')] });
  assert.deepEqual(h.listens.request[1], ['requestHeaders', 'extraHeaders']);
  const from = { initiator: 'https://app.example.com' };
  await h.request('https://api.example.com/me', { authorization: 'Bearer one' }, from);
  await h.request('https://api.example.com/me', { Authorization: 'Bearer two' }, from);
  h.origins.push('*://*.example.net/*');
  await h.request('https://api.example.net/me', { Authorization: 'Bearer outside' }, from);
  await h.request('https://www.example.com/me', { Authorization: 'Bearer of a site not kept' });
  await h.tick(2_000);
  assert.deepEqual(h.puts().map((p) => p.authorizations), [{ 'api.example.com': 'Bearer two' }]);
  assert.equal((await h.send('state')).sites[0].authorization, true);
  await h.request('https://api.example.com/me', { Authorization: 'Bearer two' }, from);
  await h.tick(20_000);
  assert.equal(h.puts().length, 1, 'the same header again is no news');
  assert.doesNotMatch(JSON.stringify(h.local.data), /Bearer/);
});

test('a page that calls any number of hosts, or sends a huge header, does not get in the way', async (t) => {
  const h = await browser(t, { ...KEPT, jar: [cookie('sid', 's1', 'app.example.com')] });
  const from = { initiator: 'https://app.example.com' };
  await h.request('https://h0.example.com/', { Authorization: 'x'.repeat(20_000) }, from);
  await h.tick(20_000);
  assert.equal(h.puts().length, 0);
  for (let i = 1; i <= 30; i++) await h.request(`https://h${i}.example.com/`, { Authorization: `Bearer ${i}` }, from);
  await h.request('https://h11.example.com/', { Authorization: 'Bearer again' }, from);
  await h.tick(20_000);
  const sent = Object.keys(h.puts().at(-1).authorizations);
  assert.deepEqual([sent.length, sent[0], sent.at(-1)], [20, 'h12.example.com', 'h11.example.com'], 'the latest ones');
});

test('cookies of a parent domain outside the permission are read off the site’s own requests', async (t) => {
  const own = cookie('sid', 's1', 'app.example.org');
  const h = await browser(t, { kept: { 'app.example.org': 'app.example.org' }, origins: [`${SERVER}/*`, '*://app.example.org/*'], jar: [own, cookie('sso', 'p1', '.example.org')] });
  await h.request('https://app.example.org/', { Cookie: 'sid=s1; sso=p1' }, { type: 'main_frame' });
  await h.tick(2_000);
  assert.deepEqual(h.puts()[0].cookies.map((c) => [c.name, c.value, c.domain]), [['sid', 's1', 'app.example.org'], ['sso', 'p1', 'app.example.org']]);
  await h.request('https://app.example.org/', { Cookie: 'sid=s1' }, { type: 'main_frame' });
  await h.tick(10_000);
  assert.deepEqual(h.puts()[1].cookies.map((c) => c.name), ['sid']);
});

test('a sign-in whose cookies are gone gets the badge until they are back', async (t) => {
  const sid = cookie('sid', 's1', 'app.example.com');
  const h = await browser(t, { ...KEPT, jar: [sid, cookie('__cf_bm', 'w', 'app.example.com'), cookie('lang', 'en', 'app.example.com', { httpOnly: false })] });
  await h.on.alarm({ name: 'refresh' });
  assert.equal(h.badge, '');
  h.jar.shift();
  await h.on.alarm({ name: 'refresh' });
  assert.deepEqual([(await h.send('state')).sites[0].gone, h.badge], [true, '!']);
  h.jar.push(sid);
  await h.on.alarm({ name: 'refresh' });
  assert.equal(h.badge, '');
});

test('Remove wipes the site in AutoAR, later when it is away, and gives the permission back', async (t) => {
  const h = await browser(t, { ...KEPT, jar: [cookie('sid', 's1', 'app.example.com')], answers: { '*': 'offline' } });
  let state = await h.send('remove', { host: 'app.example.com' });
  assert.equal(state.sites[0].leaving, true);
  delete h.answers['*'];
  await h.on.alarm({ name: 'retry' });
  state = await h.send('state');
  assert.deepEqual([state.sites, h.puts(), h.origins], [[], [], [`${SERVER}/*`]]);
  assert.equal(h.calls.at(-1).path, '/session?site=app.example.com');

  await h.send('disconnect');
  assert.deepEqual([h.calls.at(-1).method, h.calls.at(-1).path, h.local.data.link, h.origins], ['DELETE', '', null, []]);
});

test('recording: the real Cookie and Set-Cookie headers are in the pair, whenever Chrome sends them', async (t) => {
  const h = await browser(t);
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  assert.equal(h.badge, 'REC');
  h.visit('1', 'https://app.example.com/a', { order: 'first', set: 'sid=new; HttpOnly\ncsrf=x' });
  h.visit('2', 'https://app.example.com/b', { order: 'last' });
  h.visit('3', 'https://app.example.com/c', { order: 'never' });
  await settle();
  await h.tick(1_000);
  const state = await h.send('stop');
  const [a, b, c] = ['a', 'b', 'c'].map((p) => h.sent().find((e) => e.url.endsWith(`/${p}`)));
  assert.deepEqual(a.requestHeaders, { Cookie: 'sid=1', Host: 'app.example.com' });
  assert.deepEqual(a.responseHeaders, { 'content-type': 'text/html', 'set-cookie': 'sid=new; HttpOnly, csrf=x' });
  assert.equal(a.responseBody, 'text');
  assert.equal(b.requestHeaders.Cookie, 'sid=2');
  assert.deepEqual(c.requestHeaders, { Accept: '*/*' });
  assert.deepEqual([state.recording.tabId, state.recording.ingested, h.badge, h.commands.at(-1)], [null, 3, '', 'detach']);
});

test('recording: each hop of a redirect is a pair of its own, with its own cookies', async (t) => {
  const h = await browser(t);
  h.body = { body: '<html>ok</html>' };
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  const wire = (cookies, set) => {
    h.debug('requestWillBeSentExtraInfo', { requestId: '1', headers: { Cookie: cookies } });
    h.debug('responseReceivedExtraInfo', { requestId: '1', headers: { 'Set-Cookie': set } });
  };
  h.debug('requestWillBeSent', { requestId: '1', request: { method: 'POST', url: 'https://app.example.com/login', headers: {}, postData: 'user=a' } });
  wire('pre=1', 'sid=1');
  h.debug('requestWillBeSent', {
    requestId: '1', redirectHasExtraInfo: true, redirectResponse: { status: 302, headers: { Location: '/home', 'X-Trace': 'one\ntwo' } },
    request: { method: 'GET', url: 'https://app.example.com/home', headers: {} },
  });
  h.debug('responseReceived', { requestId: '1', hasExtraInfo: true, response: { status: 200, headers: { 'Content-Type': 'text/html' } } });
  h.debug('loadingFinished', { requestId: '1' });
  wire('pre=1; sid=1', 'seen=1');
  await settle();
  await h.send('stop');
  assert.deepEqual(h.sent().map((e) => [e.method, e.status, e.requestBody, e.requestHeaders.Cookie, e.responseHeaders['set-cookie'], e.responseBody]), [
    ['POST', 302, 'user=a', 'pre=1', 'sid=1', ''],
    ['GET', 200, '', 'pre=1; sid=1', 'seen=1', '<html>ok</html>'],
  ]);
  assert.deepEqual([h.sent()[0].responseHeaders.location, h.sent()[0].responseHeaders['x-trace']], ['/home', 'one, two']);
  assert.equal(h.commands.filter((c) => c === 'Network.getResponseBody').length, 1);
});

test('recording: an answer that the page does not read is there too, after a while, at once with Stop or when the page is left', async (t) => {
  const h = await browser(t);
  const answered = (id, method) => {
    h.debug('requestWillBeSent', { requestId: id, request: { method, url: `https://app.example.com/${id}`, headers: {} } });
    h.debug('responseReceived', { requestId: id, response: { status: 200, headers: { 'Content-Type': 'application/json' } } });
  };
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  answered('unread', 'DELETE');
  answered('slow', 'GET');
  answered('left', 'PUT');
  h.debug('requestWillBeSent', { requestId: 'none', request: { method: 'GET', url: 'https://app.example.com/none', headers: {} } });
  h.debug('loadingFailed', { requestId: 'none', canceled: true });
  h.debug('loadingFailed', { requestId: 'left', canceled: true });
  await settle();
  await h.tick(4_000);
  h.debug('dataReceived', { requestId: 'slow', dataLength: 10 });
  await settle();
  assert.deepEqual(h.sent().map((e) => e.url.split('/').pop()), ['left']);
  await h.tick(1_000);
  await h.tick(3_000);
  assert.deepEqual(h.sent().map((e) => `${e.method} ${e.status} ${e.url.split('/').pop()}`), ['PUT 200 left', 'DELETE 200 unread']);
  h.debug('loadingFinished', { requestId: 'unread' });
  answered('last', 'POST');
  await h.send('stop');
  assert.deepEqual(h.sent().map((e) => e.url.split('/').pop()), ['left', 'unread', 'slow', 'last'], 'each of them once');
});

test('recording: hosts outside the scope and AutoAR itself are never sent', async (t) => {
  const h = await browser(t);
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  const urls = ['https://app.example.com/a', 'https://cdn.example.net/x.js', `${SERVER}/api/auth/token`, 'https://example.com/apex', 'https://app.example.org/b'];
  urls.forEach((url, i) => h.visit(String(i), url));
  await settle();
  assert.equal(h.commands.filter((c) => c === 'Network.getResponseBody').length, 2, 'their bodies are not even read');
  await h.tick(3_000);
  assert.deepEqual(h.sent().map((e) => e.url), [urls[0], urls[4]], 'a small batch does not wait for Stop');
  await h.send('stop');
  assert.equal(h.sent().length, 2);
});

test('recording: many answers at once arrive once each, and Stop or a closed tab sends all that waits', async (t) => {
  const h = await browser(t);
  const all = Array.from({ length: 34 }, (_, i) => `https://app.example.com/${i}`);
  for (const end of ['stop', 'close']) {
    h.answers['POST /traffic'] = 'offline';
    await h.send('record', { tabId: 7, url: all[0] });
    all.forEach((url, i) => h.visit(`${end}${i}`, url));
    await settle();
    assert.match((await h.send('state')).recording.error, /cannot be reached/);
    delete h.answers['POST /traffic'];
    h.calls.length = 0;
    if (end === 'stop') await h.send('stop');
    else await h.on.detach({ tabId: 7 }, 'target_closed');
    assert.deepEqual(h.sent().map((e) => e.url).sort(), [...all].sort(), end);
    assert.ok(h.calls.every((c) => c.body.exchanges.length > 0 && c.body.exchanges.length <= 10), end);
    const { recording } = await h.send('state');
    assert.deepEqual([recording.tabId, recording.ingested, recording.error], [null, 34, ''], end);
  }
});

test('recording: while AutoAR is away one request at a time asks for it, and Stop lets go of the tab', async (t) => {
  const h = await browser(t);
  let give;
  h.answers['POST /traffic'] = new Promise((done) => { give = done; });
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  const visit = async (from, to) => {
    for (let i = from; i < to; i++) h.visit(String(i), `https://app.example.com/${i}`);
    await settle();
  };
  const tries = () => h.calls.filter((c) => c.path === '/traffic').length;
  await visit(0, 60);
  assert.equal(tries(), 1);
  give();
  await visit(60, 300);
  assert.equal(tries(), 1, 'what comes now waits');
  await h.tick(10_000);
  assert.equal(tries(), 2);
  h.answers['POST /traffic'] = new Promise(() => {}); // Stop does not wait for it
  void h.send('stop');
  await settle();
  assert.deepEqual([tries(), h.commands.at(-1), h.badge], [3, 'detach', '']);
});

// The server's half of it is TestBrowserLinkContract in internal/api.
test('the contract: these are the requests, and these answers are understood', async (t) => {
  const steps = JSON.parse(fs.readFileSync(path.join(__dirname, 'browser-link-contract.json'), 'utf8'));
  const h = await browser(t, {
    linked: false,
    origins: [],
    jar: [
      cookie('sid', 'fake-session-1', 'app.example.com', { expirationDate: 1900000000.5 }),
      cookie('sso', 'fake=sso&1', '.example.com', { sameSite: 'no_restriction' }),
      cookie('deep', 'below', 'app.example.com', { path: '/admin', httpOnly: false, sameSite: 'unspecified' }),
    ],
  });
  const done = [];
  globalThis.fetch = async (url, init) => {
    if (url.startsWith('chrome-extension:')) return h.fetch(url, init);
    const { status, answer } = steps[done.length];
    done.push({ method: init.method, path: url.slice(`${SERVER}/api/browser-link`.length), signed: init.headers.Authorization === 'Bearer abl_FAKE', ...(init.body && { body: JSON.parse(init.body) }) });
    return new Response(answer ? JSON.stringify(answer) : null, { status });
  };
  await h.press({ type: 'connect', code: 'k7qdm2xr', name: 'attacker' }, [`${SERVER}/*`]);
  await h.press({ type: 'keep', host: 'app.example.com' }, ['*://*.example.com/*']);
  await h.request('https://api.example.com/me', { Authorization: 'Bearer fake-bearer-1' }, { initiator: 'https://app.example.com' });
  await h.tick(10_000);
  await h.send('record', { tabId: 7, url: 'https://app.example.com/' });
  h.debug('requestWillBeSent', { requestId: '1', request: { method: 'POST', url: 'https://app.example.com/login', headers: {}, postData: 'user=a' } });
  h.debug('requestWillBeSentExtraInfo', { requestId: '1', headers: { ':path': '/login', Cookie: 'sid=fake-session-1', Host: 'app.example.com' } });
  h.debug('responseReceivedExtraInfo', { requestId: '1', headers: { 'Set-Cookie': 'sid=fake-session-2; HttpOnly\nlang=en' } });
  h.debug('responseReceived', { requestId: '1', hasExtraInfo: true, response: { status: 200, headers: { 'Content-Type': 'text/html' } } });
  h.debug('loadingFinished', { requestId: '1' });
  await settle();
  const { link, sites, recording } = await h.send('stop');
  assert.deepEqual(link, { name: 'attacker', hunt: { id: 12, name: 'Hunt of 12', state: 'running' } });
  assert.deepEqual([sites[0].cookies, sites[0].authorization, sites[0].error, recording.ingested, recording.error], [3, true, '', 1, '']);
  await h.send('remove', { host: 'app.example.com' });
  await h.send('disconnect');
  assert.deepEqual(done, steps.map((s) => s.request));
  assert.equal((await h.send('state')).notice, '');
});
