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
async function browser(t, { linked = true, kept = {}, origins = [`${SERVER}/*`], jar = [], answers = {}, allow = true } = {}) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.UTC(2030, 0, 1) });
  const on = {};
  const event = (name) => ({ addListener: (fn, ...how) => { on[name] = fn; h.listens[name] = how; }, removeListener: () => { delete on[name]; } });
  const store = (data) => ({
    data,
    get: async (wanted) => ({ ...structuredClone(wanted), ...structuredClone(data) }),
    set: async (more) => { Object.assign(data, structuredClone(more)); },
  });
  const h = { on, calls: [], asked: [], alarms: {}, badge: '', listens: {}, commands: [], origins: [...origins], jar, answers, allow, body: { body: 'text' }, closesPopup: false };
  const site = (pattern) => ({ pattern, cookies: 1, strong: 1, gone: false, authorization: false, sent: 1, error: '' });
  h.local = store(linked ? {
    link: { token: TOKEN, name: 'attacker', hunt: { id: 12, name: 'Acme', state: 'running' }, scope: SCOPE },
    sites: Object.fromEntries(Object.entries(kept).map(([host, pattern]) => [host, site(pattern)])),
  } : {});
  h.session = store({});
  h.chrome = {
    action: { setBadgeText: ({ text }) => { h.badge = text; }, setBadgeBackgroundColor() {} },
    alarms: {
      get: async (name) => h.alarms[name],
      create: async (name, how) => { h.alarms[name] = how; },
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
      contains: async (what) => what.origins.every((o) => h.origins.includes(o)),
      getAll: async () => ({ origins: [...h.origins] }),
      remove: async (what) => { h.origins = h.origins.filter((o) => !what.origins.includes(o)); },
      onAdded: event('permission'),
    },
    runtime: {
      getURL: (file) => `chrome-extension://fake/${file}`,
      onMessage: event('message'),
      onStartup: event('startup'),
      sendMessage: (message) => new Promise((done) => { on.message(message, {}, done); }),
    },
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
    if (call.path === '/traffic') return { ok: true, status: 200, json: async () => ({ ingested: call.body.exchanges.length, failed: 0 }) };
    if (call.method === 'GET') return { ok: true, status: 200, json: async () => ({ hunt: { id: 12, name: 'Acme', state: 'paused' }, sites: SCOPE }) };
    return { ok: true, status: 204, json: async () => { throw new SyntaxError('no body'); } };
  };
  h.send = (type, more) => h.chrome.runtime.sendMessage({ type, ...more });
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
  assert.equal(manifest.version, '1.1.0');
  assert.deepEqual(manifest.permissions, ['activeTab', 'alarms', 'cookies', 'debugger', 'storage', 'webRequest']);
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
  assert.match((await h.send('state')).error, /outside the hunt’s scope/);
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
    return (h.elements[id] ??= { textContent: '', hidden: false });
  };
  const h = { elements: {}, on: {}, timers: [], location: { hash, pathname: '/browser-link' }, went: [], now: Date.UTC(2030, 0, 1, 12) };
  h.document = { title: /<title>(.*)<\/title>/.exec(html)[1], getElementById: element };
  class Clock extends Date {
    constructor(...given) { super(...(given.length ? given : [h.now])); }
    static now() { return h.now; }
  }
  vm.runInNewContext(fs.readFileSync(path.join(page, 'page.js'), 'utf8'), {
    document: h.document, location: h.location, URLSearchParams, Date: Clock,
    history: { replaceState: (_state, _title, url) => { h.went.push(url); h.location.hash = ''; } },
    addEventListener: (name, fn) => { h.on[name] = fn; },
    setTimeout: (fn, ms) => h.timers.push({ fn, ms }), clearTimeout: (id) => { if (id) h.timers[id - 1].fn = () => {}; },
  });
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
