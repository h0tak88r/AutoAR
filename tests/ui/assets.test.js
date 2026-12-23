// Assets page: what AutoAR knows about its targets, in eight tabs. Names, titles and
// addresses come from targets, so the tests feed hostile text and look for what became of
// it; the address of the page has to lead back to the rows it was copied from.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
const EVIL = '"><img src=x onerror=alert(1)>';
const now = Math.floor(Date.now() / 1000);
const acme = { platform: 'h1', handle: 'acme', name: 'Acme Inc' };
const ROWS = {
  programs: { ...acme, domains: 4, subdomains: 91234, live: 0, scope: ['*.example.com', 'api.example.com', 'c.example.com', 'd.example.com', 'e.example.com', 'f.example.com'], scope_total: 40 },
  domains: { id: 1, domain: 'example.com', programs: [acme], subdomains: 638, live: 12, endpoints: 0, added: now - 7200 },
  ips: { ip: '192.0.2.7', net: '192.0.2.0/24', hosts: ['a.example.com'], hosts_total: 1, ports: [{ port: 22, service: 'ssh' }, { port: 9000, service: '' }], ports_total: 2, last_seen: now - 60 },
  subdomains: { id: 5, host: 'www.example.com', domain: 'example.com', live: true, url: 'https://www.example.com', status: 200, http_status: 301, https_status: 200, title: 'Sign in', tech: ['Nginx:1.28', 'HSTS'], record_type: 'CNAME', records: ['a.example.net'], ip: '192.0.2.7', programs: [acme], first_seen: now - 7200, last_seen: now - 60 },
  apps: { id: 3, name: 'Acme Pay', bundle_id: 'com.example.pay', platform: 'ios', program: acme, in_scope: true, url: 'https://apps.example.com/1' },
  ports: { host: 'www.example.com', url: '', port: 22, service: 'ssh', ip: '192.0.2.7', first_seen: now - 7200, last_seen: now - 60 },
  js: { id: 4, url: 'https://www.example.com/static/js/main.3f2a1bc4.js', host: 'www.example.com', path: '/static/js/main.{id}.js', endpoints: 1204, source: 'scan', first_seen: now - 7200, last_seen: now - 60 },
  endpoints: { id: 9, method: 'post', url: 'https://api.example.com/v1/login', host: 'api.example.com', path: '/v1/login', params: [{ name: 'next', location: 'query' }], source: 'js', first_seen: now - 7200, last_seen: now - 60 },
};
const COUNTS = { programs: 1204, domains: 7436, ips: 14990, subdomains: 1231663, apps: 2500, ports: 329908, endpoints: 801234, js: 13221, total: 2402156 };

// page opens the page over a pretend server and a pretend browser history. Its parts keep
// the HTML that is written into them, and a click needs its control to be in there.
async function page({ at = '/assets', total = 1, rows = {}, counts = COUNTS, answers = {}, store = {}, tenant = false } = {}) {
  const calls = [], toasts = [], went = [], asked = [], parts = {};
  const element = () => {
    const classes = new Set();
    const inner = {};
    return {
      on: {}, attrs: {}, dataset: {}, style: {}, children: Array.from({ length: 30 }, () => ({ scrollIntoView() {} })), hidden: false, disabled: false, innerHTML: '', textContent: '', value: '', selectionStart: 0,
      classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c), toggle: (c, on) => classes[on ? 'add' : 'delete'](c) },
      setAttribute(k, v) { this.attrs[k] = String(v); }, removeAttribute(k) { delete this.attrs[k]; },
      addEventListener(type, fn) { this.on[type] = fn; }, querySelector: (sel) => (inner[sel] ||= element()), querySelectorAll: () => [],
      setRangeText(text, from, to) { this.value = this.value.slice(0, from) + text + this.value.slice(to); this.selectionStart = from + text.length; },
      scrollIntoView() {}, scrollLeft: 0, scrollTop: 0, scrollTo(_, y) { this.scrollTop = y; }, focus() { this.focused = true; },
    };
  };
  const part = (id) => (parts[id] ||= element());
  const visited = [at];
  const location = { get pathname() { return visited.at(-1).split('?')[0]; }, get search() { return visited.at(-1).split('?')[1] ? `?${visited.at(-1).split('?')[1]}` : ''; } };
  const states = [null];
  const history = {
    get state() { return states.at(-1); },
    pushState: (state, _, url) => { visited.push(url); states.push(state); },
    replaceState: (state, _, url) => { visited[visited.length - 1] = url; states[states.length - 1] = state; },
    back: () => { visited.pop(); states.pop(); },
  };
  const answer = async (key, found) => {
    const a = answers[key];
    if (typeof a === 'function') return a();
    if (a instanceof Error) throw a;
    return a || found;
  };
  const window = {
    API: '', state: { config: { tenant } }, timeAgo: () => '2h ago',
    apiFetch: async (url) => {
      calls.push(url);
      const p = new URLSearchParams(url.split('?')[1]);
      const tab = p.get('tab');
      return url.startsWith('/api/assets?') ? answer('list', { tab, total, page: 1, size: 50, items: total ? [rows[tab] || ROWS[tab]] : [] }) : answer('counts', counts);
    },
    apiPost: async (url, body) => { calls.push(`POST ${url} ${JSON.stringify(body)}`); return answer('post', {}); },
    apiDelete: async (url) => { calls.push(`DELETE ${url}`); return answer('delete', {}); },
    buildAuthHeaders: async () => ({ Authorization: 'Bearer x' }),
    copyToClipboard: async (text) => { went.push(`copy ${await text}`); },
    navigateTo: (view, o) => went.push(`${view}${o ? ` ${JSON.stringify(o)}` : ''}`),
    showToast: (...a) => toasts.push(a.join(' | ')),
  };
  for (const name of ['promptRootPipeline', 'promptRunGlobalNuclei', 'promptImportSubdomains', 'promptRetryCnames']) window[name] = () => went.push(name);
  const a = { click() { went.push(`file ${this.download}`); } };
  const ctx = vm.createContext({
    window, location, history, URLSearchParams, console, setTimeout: (fn, ms) => setTimeout(fn, ms / 100), clearTimeout,
    document: { getElementById: part, addEventListener() {}, createElement: () => a },
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } },
    URL: { createObjectURL: (b) => b, revokeObjectURL() {} },
    fetch: async (url, o) => { calls.push(`${url} as ${o.headers.Authorization}`); return answer('export', { ok: true, text: async () => 'a.example.com\nb.example.com\n', blob: async () => 'blob' }); },
  });
  for (const f of ['html-escape.js', 'ui-helpers.js', 'assets.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  Object.assign(window, {
    esc: window.HtmlEscapePage.esc, uiIcon: (name) => `<svg data-i="${name}"></svg>`,
    uiConfirm: async (text) => { asked.push(text); return p.confirm; }, uiPrompt: async (text) => { asked.push(text); return p.confirm ? 'corpus' : null; },
  });
  const rest = () => new Promise((r) => setTimeout(r, 12));
  const html = () => part('as-table').innerHTML;
  const written = () => ['as-tabs', 'as-table', 'as-menu', 'as-help'].map((id) => part(id).innerHTML).join('') + read('index.html').split('id="view-assets"')[1].split('/view-assets')[0];
  // press clicks what the selector would find; dataset and the rest are what the page reads from it.
  const press = async (sel, el, more) => {
    const e = { target: { closest: (s) => (s === sel ? el : null) }, preventDefault() { this.stopped = true; }, ...more };
    part('view-assets').on.click(e);
    await rest();
    return e;
  };
  const p = {
    window, history, press, calls, toasts, went, asked, visited, store, html, part, rest, confirm: true, url: () => visited.at(-1),
    text: (id = 'as-table') => part(id).innerHTML.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim(),
    lists: () => calls.filter((c) => c.startsWith('/api/assets?')).map((c) => decodeURIComponent(c.split('?')[1])),
    act: (name) => { assert.ok(written().includes(`data-as="${name}"`), `no control ${name}`); return press('[data-as]', { dataset: { as: name } }); },
    tab: (name) => { assert.ok(written().includes(`data-as-tab="${name}"`), `no tab ${name}`); return press('[data-as-tab]', { dataset: { asTab: name } }); },
    link: (href, more) => { assert.ok(html().includes(`href="${window.esc(href)}"`), `no link ${href} in ${html()}`); return press('a[href^="/assets?"]', { getAttribute: () => href }, more); },
    remove: (name) => { assert.ok(html().includes(`data-as-delete="${window.esc(name)}"`), `no button for ${name}`); return press('[data-as-delete]', { dataset: { asDelete: name } }); },
    turn: (id) => press('#as-prev, #as-next', { id }),
    example: (text) => { assert.ok(part('as-help').innerHTML.includes(`>${window.esc(text)}</button>`), `no example ${text}`); return press('[data-as-example]', { textContent: text }); },
    change: async (el) => { part('view-assets').on.change({ target: el }); await rest(); return el; },
    // type writes a search and shows the suggestions; they are gone from the page once it is left.
    type: (text) => { const box = part('as-q'); box.value = text; box.selectionStart = text.length; box.on.input(); return p.text('as-hints'); },
    key: async (key, more) => { const e = { key, preventDefault() { this.stopped = true; }, ...more }; part('as-q').on.keydown(e); await rest(); return e; },
    menu: () => { part('as-actions').on.toggle(); return [...part('as-menu').innerHTML.matchAll(/data-as="(\w+)">([^<]+)/g)].map((m) => m[2]); },
  };
  await window.loadAssetsPage();
  return p;
}

test('every tab asks for its rows and shows what is known of them', async () => {
  const p = await page();
  const seen = {};
  for (const tab of Object.keys(ROWS)) {
    await p.tab(tab);
    seen[tab] = p.text();
  }
  assert.deepEqual(seen, {
    programs: 'Program Domains Subdomains Live Scope Acme Inc h1 4 91,234 0 *.example.com api.example.com c.example.com +37 d.example.com e.example.com f.example.com +34',
    domains: 'Domain Program Subdomains Live Endpoints Added example.com Acme Inc 638 12 0 2h ago',
    ips: 'IP C-segment Hosts Open ports 192.0.2.7 192.0.2.0/24 a.example.com 22 ssh 9000',
    subdomains: 'Subdomain Root domain Status Title Technologies Record IP www.example.com example.com https 200 http 301 Sign in Nginx:1.28 HSTS CNAME a.example.net 192.0.2.7',
    apps: 'App Bundle ID Platform Program Scope Acme Pay com.example.pay iOS Acme Inc In scope',
    ports: 'Host Port Service IP First seen Last seen www.example.com 22 ssh 192.0.2.7 2h ago 2h ago',
    js: 'File Host Endpoints Found by Last seen main.3f2a1bc4.js /static/js/ www.example.com 1,204 Scan 2h ago',
    endpoints: 'Method URL Params Found by POST https://api.example.com/v1/login next JS scan',
  });
  assert.deepEqual(p.lists(), ['tab=subdomains&live=1&page=1&size=50', ...Object.keys(ROWS).map((t) => `tab=${t}${t === 'subdomains' ? '&live=1' : ''}&page=1&size=50`)]);
  assert.equal(p.part('as-total').textContent, '2,402,156 assets in total');
  assert.equal(p.part('as-tab-ports').querySelector('.fx-n').textContent, '329,908');
  assert.equal(p.part('as-live').hidden, true, '"Live only" is about subdomains');
});

test('a subdomain shows whether it answers, a port when it was seen, a file where it is', async () => {
  const p = await page();
  assert.match(p.html(), /aria-label="Live"[^>]*><\/span><a href="https:\/\/www\.example\.com" target="_blank" rel="noopener noreferrer">www\.example\.com<\/a>/);
  assert.match(p.html(), /color:var\(--accent-emerald\)"><small>https<\/small> 200<\/span><span class="as-code" style="color:var\(--accent-cyan\)"><small>http<\/small> 301/);
  await p.tab('ports');
  assert.match(p.html(), /<tr class="eg-tr" title="First seen 2h ago · Last seen 2h ago">/);
  await p.tab('js');
  assert.match(p.html(), /<b><a href="https:\/\/www\.example\.com\/static\/js\/main\.3f2a1bc4\.js" target="_blank" rel="noopener noreferrer">main\.3f2a1bc4\.js<\/a><\/b>/);
  assert.match((await page({ at: '/assets?tab=js', rows: { js: { url: 'http://example.com:8080/app.js/', host: 'example.com', endpoints: 0 } } })).text(), / app\.js \/ example\.com — — —$/, 'no endpoints is no number');
  const dead = await page({ at: '/assets?tab=subdomains&live=0', rows: { subdomains: { host: 'old.example.com', domain: 'example.com', live: false } } });
  assert.match(dead.text(), /old\.example\.com example\.com Dead — — — —$/);
  assert.match(dead.html(), /aria-label="Dead"/);
  assert.doesNotMatch(dead.html(), /undefined|null|NaN/, 'a host of which nothing else is known');
});

test('what targets and scans wrote stays text', async () => {
  const bad = (v) => (typeof v === 'string' ? `${v}${EVIL}` : Array.isArray(v) ? v.map(bad) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, bad(x)])) : v);
  const rows = bad(ROWS);
  for (const r of Object.values(rows)) if (r.url) r.url = `javascript:alert(1)//${EVIL}`;
  const p = await page({ rows });
  for (const tab of Object.keys(ROWS)) {
    await p.tab(tab);
    assert.ok(p.text().includes('&lt;img'), tab);
    assert.doesNotMatch(p.html(), /<img|href="javascript|="[^"]*"[^\s>]/, tab);
  }
  assert.match(p.html(), /data-m=""/, 'a method that is none gets no colour');
  const failed = await page({ answers: { list: new Error(`no ${EVIL}`) } });
  assert.match(failed.text(), /could not be loaded: no &quot;&gt;&lt;img src=x onerror=alert\(1\)&gt;\. Try again$/);
  await failed.act('retry');
  assert.equal(failed.lists().length, 2);
  const unknown = await page({ answers: { list: { total: 0, items: [], ignored: [EVIL] } } });
  assert.equal(unknown.part('as-note').textContent, `This tab does not know: ${EVIL}`, 'written as text');
});

test('the address says what is shown, and the old pages lead to their tab', async () => {
  for (const [at, to, asks] of [
    ['/assets', '/assets?tab=subdomains', 'tab=subdomains&live=1&page=1&size=50'],
    ['/domains', '/assets?tab=domains', 'tab=domains&page=1&size=50'],
    ['/ui/subdomains', '/assets?tab=subdomains', 'tab=subdomains&live=1&page=1&size=50'],
    ['/ports/', '/assets?tab=ports', 'tab=ports&page=1&size=50'],
    ['/assets?tab=none&page=x', '/assets?tab=subdomains', 'tab=subdomains&live=1&page=1&size=50'],
    ['/assets?tab=toString', '/assets?tab=subdomains', 'tab=subdomains&live=1&page=1&size=50'],
    ['/assets?tab=ports&q=port%3D%3D22&page=3', '/assets?tab=ports&q=port%3D%3D22&page=3', 'tab=ports&q=port==22&page=3&size=50'],
    ['/assets?tab=subdomains&q=a+b&live=0', '/assets?tab=subdomains&q=a+b&live=0', 'tab=subdomains&q=a+b&page=1&size=50'],
  ]) {
    const p = await page({ at, total: 500 });
    assert.deepEqual(p.visited, [to], `${at} takes no step for Back`);
    assert.deepEqual(p.lists(), [asks], at);
  }
  const p = await page({ store: { 'as.tab': 'ports', 'as.size': '100' } });
  assert.deepEqual([p.url(), p.lists()[0]], ['/assets?tab=ports', 'tab=ports&page=1&size=100'], 'the tab and the rows of the last visit');
  await p.tab('apps');
  assert.equal(p.store['as.tab'], 'apps');
  p.window.AssetsPage.open('/assets?tab=endpoints&q=x');
  assert.deepEqual([p.url(), p.went], ['/assets?tab=endpoints&q=x', ['assets {"noHistory":true}']]);
  await p.window.loadAssetsPage();
  assert.deepEqual([p.part('as-q').value, p.lists().at(-1)], ['x', 'tab=endpoints&q=x&page=1&size=100']);
});

test('the router knows the page, its old addresses and its name', () => {
  const window = { addEventListener() {} };
  const ctx = vm.createContext({ window, document: { getElementById: () => null }, location: { pathname: '/' }, console });
  for (const f of ['app-config-state.js', 'router-core.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  const { VIEWS } = window.AppConfigState;
  assert.equal(window.pathForView('assets'), '/assets');
  for (const at of ['/assets', '/assets/', '/domains', '/subdomains', '/ports', '/ui/domains', '/ui/ports/']) assert.equal(window.viewForPath(at), 'assets', at);
  assert.ok(VIEWS.includes('assets'));
  for (const old of ['domains', 'subdomains', 'ports']) assert.ok(!VIEWS.includes(old), old);
  assert.match(read('index.html'), /id="view-assets"/);
  assert.doesNotMatch(read('index.html'), /id="(?:view|nav)-(?:domains|subdomains|ports)"|pages\/(?:domains|ports)\.js/);
});

test('a program, a root domain, an address and a count lead one level down', async () => {
  const p = await page({ at: '/assets?tab=programs' });
  await p.link('/assets?tab=domains&q=program%3D%3Dacme');
  assert.deepEqual([p.url(), p.part('as-q').value], ['/assets?tab=domains&q=program%3D%3Dacme', 'program==acme']);
  await p.link('/assets?tab=subdomains&q=root_domain%3D%3Dexample.com'); // the live ones
  assert.equal(p.lists().at(-1), 'tab=subdomains&q=root_domain==example.com&live=1&page=1&size=50');
  await p.link('/assets?tab=subdomains&q=ip%3D%3D192.0.2.7&live=0');
  assert.equal(p.lists().at(-1), 'tab=subdomains&q=ip==192.0.2.7&page=1&size=50', 'dead ones too');
  assert.equal(p.visited.length, 4, 'each is a step for Back');
  const e = await p.link('/assets?tab=subdomains&q=ip%3D%3D192.0.2.7&live=0', { metaKey: true });
  assert.deepEqual([e.stopped, p.visited.length], [undefined, 4], 'a new tab is the browser\'s');
  const q = await page({ at: '/assets?tab=programs', rows: { programs: { platform: 'h1', handle: '', name: 'Acme "Pay" (EU)', domains: 1 } } });
  await q.link('/assets?tab=domains&q=program%3D%3D%22Acme+Pay+%28EU%29%22');
  assert.equal(q.part('as-q').value, 'program=="Acme Pay (EU)"', 'spaces and brackets go into quotes');
});

test('Back leads to the row it was left at', async () => {
  const p = await page({ at: '/assets?tab=programs' });
  const table = p.part('as-table');
  table.scrollTop = 600;
  await p.link('/assets?tab=domains&q=program%3D%3Dacme');
  assert.equal(table.scrollTop, 0);
  p.history.back();
  await p.window.loadAssetsPage();
  assert.deepEqual([p.url(), table.scrollTop], ['/assets?tab=programs', 600]);
  table.scrollTop = 80;
  await p.act('refresh');
  assert.equal(table.scrollTop, 80, 'a Refresh stays where it is');
});

test('three chips, the rest behind "+4", and what the server left out behind a link', async () => {
  const ports = [80, 443, 22, 8080].map((port) => ({ port, service: 'http' }));
  const p = await page({ at: '/assets?tab=ips', rows: { ips: { ip: '192.0.2.7', hosts: ['a.example.com', 'b.example.com', 'c.example.com', 'd.example.com', 'e.example.com'], hosts_total: 120, ports, ports_total: 4 } } });
  assert.match(p.html(), /c\.example\.com<\/span><button type="button" class="as-more" data-as-more="117" aria-expanded="false" aria-label="Show 117 more">\+117<\/button><span class="as-rest">/);
  assert.match(p.html(), /22 http<\/span><button[^>]*>\+1<\/button><span class="as-rest"><span[^>]*>8080 http<\/span><\/span>/, 'nothing beyond the four');
  await p.link('/assets?tab=subdomains&q=ip%3D%3D192.0.2.7&live=0');
  let open = false;
  const more = { dataset: { asMore: '117' }, attrs: {}, setAttribute(k, v) { this.attrs[k] = String(v); }, parentElement: { classList: { toggle: () => (open = !open) } } };
  await p.press('[data-as-more]', more);
  assert.deepEqual([open, more.textContent, more.attrs], [true, 'Less', { 'aria-expanded': 'true', 'aria-label': 'Show less' }], 'the button stays, and the focus with it');
  await p.press('[data-as-more]', more);
  assert.deepEqual([open, more.textContent, more.attrs], [false, '+117', { 'aria-expanded': 'false', 'aria-label': 'Show 117 more' }]);
  const q = await page({ at: '/assets?tab=programs', rows: { programs: { ...ROWS.programs, handle: 'acme&co' } } });
  assert.match(q.html(), /<a href="\/programs\?platform=h1&amp;handle=acme%26co" title="[^"]*">\+34<\/a><\/span>/, 'the rest of a scope is on the page of the program');
  await q.press('a[href^="/programs?"]', { getAttribute: () => '/programs?platform=h1&handle=acme%26co' });
  assert.deepEqual([q.url(), q.went], ['/programs?platform=h1&handle=acme%26co', ['programs {"noHistory":true}']]);
  assert.match(read('styles.css'), /\.as-chips:not\(\.open\) \.as-rest \{ display: none; \}/);
});

test('the search suggests the fields of the tab, then their signs, then AND and OR', async () => {
  const p = await page({ at: '/assets?tab=ports' });
  assert.match(p.type(''), /^port Port service https, ssh, … domain Host or root domain root_domain Root domain ip/);
  assert.equal(p.type('po'), 'port Port');
  assert.equal(p.type('port'), 'port== is port!= is not port&gt; more than port&gt;= this or more port&lt; less than port&lt;= this or less');
  assert.equal(p.type('(service'), 'service= contains service== is service!= is not');
  for (const value of ['port>', 'port==22', 'title="sign in', 'title="sign po', 'title="sign a']) assert.equal(p.type(value), '', value);
  assert.equal(p.type('port==22 '), 'AND both are true OR one of them is true');
  assert.equal(p.type('port==22 a'), 'AND both are true');
  assert.equal(p.type('port==22 AND s'), 'service https, ssh, …');
  assert.equal(p.type('title="sign in" o'), 'OR one of them is true');
  await p.tab('apps');
  assert.equal(p.type('po'), '', 'an app has no port');
  assert.equal(p.type('b'), 'bundle_id Bundle ID');
  assert.equal(p.part('as-q').attrs['aria-expanded'], 'true');
  await p.key('Escape');
  assert.deepEqual([p.part('as-hints').hidden, p.part('as-q').attrs['aria-expanded'], p.part('as-q').value], [true, 'false', 'b']);
});

test('suggestions are taken with the keys or the mouse', async () => {
  const p = await page({ at: '/assets?tab=subdomains' });
  p.type('st');
  assert.equal((await p.key('Tab')).stopped, true);
  assert.equal(p.part('as-q').value, 'status');
  await p.key('ArrowDown');
  await p.key('ArrowDown');
  assert.equal(p.part('as-q').attrs['aria-activedescendant'], 'as-hint-1');
  await p.key('ArrowUp');
  await p.key('Enter');
  assert.equal(p.part('as-q').value, 'status==');
  assert.equal(p.lists().length, 1, 'nothing is searched for while the value is missing');
  p.type('status==200 a');
  p.part('as-hints').on.mousedown({ preventDefault() {}, target: { closest: () => ({ dataset: { asHint: '0' } }) } });
  assert.equal(p.part('as-q').value, 'status==200 AND ');
  p.type('');
  assert.equal((await p.key('Tab')).stopped, undefined, 'Tab leaves an empty box');
});

test('a search runs after a pause or with Enter, and not while its end is missing', async () => {
  const p = await page({ at: '/assets?tab=ports&page=4', total: 500 });
  for (const text of ['port', 'port>', 'port>=', 'title="sign in', 'port==22 a', 'port==22 AN', 'port==22 AND', 'port==22 OR ', '(']) {
    p.type(text);
    await p.rest();
    assert.equal(p.lists().length, 1, `${text} is not finished`);
  }
  p.type('p');
  p.type('port==22');
  await p.rest();
  assert.deepEqual(p.lists().slice(1), ['tab=ports&q=port==22&page=1&size=50'], 'once, from the first page');
  assert.deepEqual(p.visited, ['/assets?tab=ports&q=port%3D%3D22'], 'typing is no step for Back');
  p.type('port==22 ');
  await p.rest();
  assert.equal(p.lists().length, 2, 'a space more is the same search');
  p.type('port');
  await p.key('Enter');
  assert.equal(p.lists().at(-1), 'tab=ports&q=port&page=1&size=50', 'Enter searches for it as a word');
  await p.example('service==mysql');
  assert.deepEqual([p.part('as-q').value, p.lists().at(-1)], ['service==mysql', 'tab=ports&q=service==mysql&page=1&size=50']);
  await p.tab('subdomains');
  assert.equal(p.lists().at(-1), 'tab=subdomains&q=service==mysql&live=1&page=1&size=50', 'the search goes along to the next tab');
});

test('a search that cannot be read says why and where, and an unknown field is named', async () => {
  const wrong = (message, status, at) => ({ list: Object.assign(new Error(message), { status, at }) });
  const p = await page({ at: '/assets?tab=ports&q=%D9%85+%3Cb%3E+c', answers: wrong('Write AND or OR before this', 400, 2) });
  assert.equal(p.text(), 'Write AND or OR before this: &lt;b&gt; c . Clear the search');
  assert.equal(p.part('as-foot').hidden, true);
  await p.act('clear');
  assert.deepEqual([p.url(), p.part('as-q').value], ['/assets?tab=ports', '']);
  assert.equal((await page({ at: '/assets?q=port%3E', answers: wrong('A value is missing after port>', 400, 5) })).text(), 'A value is missing after port&gt;. Clear the search');
  assert.equal((await page({ at: '/assets?q=a', answers: wrong('This search takes too long', 503) })).text(), 'This search takes too long. Clear the search');
  assert.equal((await page({ answers: wrong('This search takes too long', 503) })).text(), 'The list could not be loaded: This search takes too long. Try again');
  assert.match(read('pages/api-client.js'), /err\.at = body && body\.at/);
  const q = await page({ at: '/assets?tab=programs&q=port%3D%3D22', answers: { list: { total: 0, items: [], ignored: ['port'] } } });
  assert.deepEqual([q.part('as-note').textContent, q.text()], ['This tab does not know: port', 'No program matches this search. Clear the search']);
});

test('nothing found, nothing live and nothing at all are three things', async () => {
  const found = await page({ at: '/assets?tab=subdomains&q=x', total: 0 });
  assert.equal(found.text(), 'No live subdomain matches this search. Clear the search');
  const live = await page({ total: 0 });
  assert.equal(live.text(), 'No subdomain is live. Show all');
  await live.act('dead');
  assert.equal(live.lists().at(-1), 'tab=subdomains&page=1&size=50');
  const empty = await page({ total: 0, counts: { total: 0, subdomains: 0 } });
  await empty.act('refresh'); // by now the page knows that there are none
  assert.equal(empty.text(), 'No subdomains tracked Launch a scan to enumerate subdomains for your domains. Launch a scan');
  const all = await page({ at: '/assets?tab=domains', total: 0 });
  assert.match(all.text(), /^No domains tracked Launch a scan to start tracking domains — or add one from the Platforms page\. Launch a scan$/);
  assert.match(all.html(), /navigateTo\((?:'|&#39;)scans(?:'|&#39;)\)/);
});

test('the foot turns pages, jumps to one and keeps the number of rows', async () => {
  const p = await page({ at: '/assets?tab=ports&q=ssh', total: 638766 });
  const foot = () => [p.part('as-range').textContent, p.part('as-page').value, p.part('as-pages').textContent, p.part('as-prev').disabled, p.part('as-next').disabled];
  assert.deepEqual(foot(), ['1–50 / 638,766', 1, '/ 12,776', true, false]);
  await p.turn('as-next');
  assert.deepEqual([p.url(), foot()], ['/assets?tab=ports&q=ssh&page=2', ['51–100 / 638,766', 2, '/ 12,776', false, false]]);
  p.part('as-q').value = 'half a sea';
  await p.turn('as-prev');
  assert.equal(p.url(), '/assets?tab=ports&q=ssh', 'pages of the search that is shown');
  const asked = p.lists().length;
  await p.change({ id: 'as-page', value: '99999' });
  assert.deepEqual([p.url(), foot()], ['/assets?tab=ports&q=ssh&page=12776', ['638,751–638,766 / 638,766', 12776, '/ 12,776', false, true]]);
  assert.equal(p.lists().length, asked + 1, 'the server is not asked for a page that is not there');
  assert.equal((await p.change({ id: 'as-page', value: 'x' })).value, 12776);
  await p.change({ id: 'as-size', value: '200' });
  assert.deepEqual([p.lists().at(-1), p.store['as.size'], p.part('as-pages').textContent], ['tab=ports&q=ssh&page=1&size=200', '200', '/ 3,194']);
  await p.tab('subdomains');
  await p.change({ type: 'checkbox', checked: false });
  assert.deepEqual([p.url(), p.lists().at(-1)], ['/assets?tab=subdomains&q=ssh&live=0', 'tab=subdomains&q=ssh&page=1&size=200']);
  const past = await page({ at: '/assets?tab=ports&page=9', total: 120 });
  await past.rest();
  assert.deepEqual([past.url(), past.lists().at(-1)], ['/assets?tab=ports&page=3', 'tab=ports&page=3&size=50'], 'a page that is gone leads to the last one');
});

test('a slow answer does not replace a newer one', async () => {
  const p = await page();
  const slow = [];
  p.window.apiFetch = (url) => new Promise((r) => { slow.push(() => r({ total: 1, items: [{ ...ROWS.subdomains, host: url.includes('new') ? 'new.example.com' : 'old.example.com' }] })); });
  await p.key('Enter');
  p.type('new');
  await p.rest();
  assert.equal(slow.length, 2);
  slow[1]();
  await p.rest();
  slow[0]();
  await p.rest();
  assert.match(p.text(), /new\.example\.com/);
});

test('each tab has the actions of the page it replaced', async () => {
  const p = await page();
  assert.deepEqual(p.menu(), ['Root pipeline', 'Run nuclei template', 'Import subdomains', 'Resolve missing CNAMEs', 'Copy all', 'Download']);
  for (const act of ['pipeline', 'nuclei', 'import', 'cnames']) await p.act(act);
  assert.deepEqual(p.went.splice(0), ['promptRootPipeline', 'promptRunGlobalNuclei', 'promptImportSubdomains', 'promptRetryCnames']);
  await p.press('#as-menu', null); // a click beside the entries does nothing
  const summary = p.part('as-actions').querySelector('summary');
  assert.equal(summary.focused, undefined);
  p.part('view-assets').on.click({ target: { closest: (s) => ({ '[data-as]': { dataset: { as: 'import' } }, '#as-menu': {} }[s] || null) } });
  assert.deepEqual([summary.focused, p.went.splice(0)], [true, ['promptImportSubdomains']], 'a dialog gives the focus back to the button of the menu');
  await p.act('copy');
  await p.act('download');
  assert.deepEqual(p.went.splice(0), ['copy a.example.com\nb.example.com\n', 'file subdomains.txt']);
  assert.deepEqual(p.toasts, ['success | Copied | 2 lines']);
  assert.equal(p.calls.filter((c) => c === '/api/assets/export?tab=subdomains&live=1 as Bearer x').length, 2);
  await p.tab('domains');
  assert.deepEqual(p.menu(), ['Copy all', 'Download']);
  const many = await page({ at: '/assets?tab=ports', total: 100001 });
  assert.deepEqual(many.menu(), ['Download'], 'a list this long is a file');
  assert.deepEqual((await page({ tenant: true })).menu().slice(0, 2), ['Root pipeline', 'Import subdomains'], 'the scan over everything is the operator\'s');
  const none = await page({ at: '/assets?tab=apps', total: 0 });
  assert.deepEqual([none.menu(), none.text('as-menu')], [[], 'Nothing to do here yet.']);
  const refused = await page({ answers: { export: { ok: false, status: 400, json: async () => ({ error: 'too long' }) } } });
  refused.menu();
  await refused.act('download');
  assert.deepEqual(refused.toasts, ['error | Not downloaded | too long']);
});

test('a root domain goes only after the question that says what goes with it', async () => {
  const p = await page({ at: '/assets?tab=domains&q=example', rows: { domains: { ...ROWS.domains, domain: 'a b.example.com' } } });
  p.confirm = false;
  await p.remove('a b.example.com');
  assert.deepEqual(p.calls.filter((c) => c.startsWith('DELETE')), []);
  assert.deepEqual(p.asked, ['Remove "a b.example.com" from the database? This deletes subdomains, related scans (and their R2 artifacts), monitor history for this root, and the subdomain monitor target if present.']);
  p.confirm = true;
  await p.remove('a b.example.com');
  assert.deepEqual(p.calls.slice(-3), ['DELETE /api/domains/a%20b.example.com', '/api/assets?tab=domains&q=example&page=1&size=50', '/api/assets/counts'], 'the same rows and the numbers again');
  assert.deepEqual(p.toasts, ['success | Domain removed | a b.example.com']);
  const failed = await page({ at: '/assets?tab=domains', answers: { delete: new Error('busy') } });
  await failed.remove('example.com');
  assert.deepEqual(failed.toasts, ['error | Could not delete domain | busy']);
});

test('the chosen tab is in sight when the strip is wider than a phone, and the head of the table covers the rows', async () => {
  const p = await page();
  p.part('as-tabs').clientWidth = 300;
  Object.assign(p.part('as-tab-ports'), { offsetLeft: 500, offsetWidth: 100 });
  p.window.apiFetch = async (url) => {
    if (url.startsWith('/api/assets?')) return { total: 1, items: [ROWS.ports] };
    p.part('as-tab-ports').offsetLeft = 700; // the numbers make the tabs before it wider
    return COUNTS;
  };
  await p.tab('ports');
  assert.equal(p.part('as-tabs').scrollLeft, 400);
  await p.act('refresh');
  assert.equal(p.part('as-tabs').scrollLeft, 600);
  p.part('as-tabs').scrollLeft = 690;
  await p.act('refresh');
  assert.equal(p.part('as-tabs').scrollLeft, 690, 'a tab that is in sight stays under the pointer');
  const css = read('styles.css');
  assert.match(css, /#as-tabs \{ position: relative;/, 'offsetLeft counts from the strip');
  assert.match(css, /\.as-tbl thead th \{ position: sticky;[^}]*background: linear-gradient\(var\(--bg-sunken\), var\(--bg-sunken\)\) var\(--bg-card\); \}/);
});

test('the numbers of the last visit hold the tabs in place until the new ones are here', async () => {
  const p = await page({ store: { 'as.counts': '{"ports":7,"total":9}' }, answers: { counts: new Error('busy') } });
  assert.deepEqual([p.part('as-total').textContent, p.part('as-tab-ports').querySelector('.fx-n').textContent], ['9 assets in total', '7']);
  assert.match(read('styles.css'), /#as-total \{ min-height: 1lh; \}/);
});

test('the tabs answer to the arrow keys, and signing out leaves nothing behind', async () => {
  const p = await page();
  const press = async (key) => { p.part('as-tabs').on.keydown({ key, preventDefault() {} }); await p.rest(); return new URLSearchParams(p.url().split('?')[1]).get('tab'); };
  assert.deepEqual([await press('ArrowRight'), await press('End'), await press('ArrowRight'), await press('ArrowLeft'), await press('Home')], ['ips', 'apps', 'programs', 'apps', 'programs']);
  assert.deepEqual([p.part('as-tab-programs').tabIndex, p.part('as-tab-programs').attrs['aria-selected'], p.part('as-tab-apps').tabIndex], [0, 'true', -1]);
  assert.equal(p.visited.length, 1, 'walking over the tabs fills no history');
  assert.equal(JSON.parse(p.store['as.counts']).ports, 329908);
  p.window.AssetsPage.clearSessionState();
  assert.deepEqual([p.html(), p.part('as-foot').hidden, p.store['as.counts']], ['', true, undefined]);
  (await page({ at: '/assets' })).window.AssetsPage.clearSessionState();
  assert.match(read('pages/dashboard-bootstrap.js'), /AssetsPage\.clearSessionState\(\)/);
});
