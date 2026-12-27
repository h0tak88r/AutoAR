// Assets page: what AutoAR knows about its targets. Names, titles and addresses come from
// targets, so the tests feed hostile text and look for what became of it; the address of
// the page has to lead back to the rows it was copied from. Programs, Scope and
// Announcements have tests of their own.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { page, read, EVIL, ROWS, COUNTS } = require('./assets-page.js');

test('every tab asks for its rows and shows what is known of them', async () => {
  const p = await page();
  const seen = {};
  for (const tab of Object.keys(ROWS)) {
    await p.tab(tab);
    seen[tab] = p.text();
  }
  assert.deepEqual(seen, {
    domains: 'Domain Program Subdomains Live Endpoints Added example.com Acme Inc 638 12 0 2h ago',
    ips: 'IP C-segment Hosts Open ports 192.0.2.7 192.0.2.0/24 a.example.com 22 ssh 9000',
    subdomains: 'Subdomain Root domain Status Title Technologies Record IP www.example.com example.com https 200 http 301 Sign in Nginx:1.28 HSTS CNAME a.example.net 192.0.2.7',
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
    ['/targets', '/assets?tab=domains', 'tab=domains&page=1&size=50'],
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
  await p.tab('ips');
  assert.equal(p.store['as.tab'], 'ips');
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
  const old = {
    assets: ['domains', 'subdomains', 'ports', 'programs', 'program-lookup', 'targets', 'announcements', 'credentials'],
    securitylab: ['keyhacks'], settings: ['report-templates'], scans: ['r2'],
  };
  for (const [view, pages] of Object.entries(old)) {
    assert.ok(VIEWS.includes(view), view);
    assert.equal(window.pathForView(view), `/${view}`);
    assert.equal(window.viewForPath(`/${view}/`), view);
    for (const name of pages) {
      assert.deepEqual([window.viewForPath(`/${name}`), window.viewForPath(`/ui/${name}/`)], [view, view], name);
      assert.ok(!VIEWS.includes(name), name);
      assert.doesNotMatch(read('index.html'), new RegExp(`id="(?:view|nav)-${name}"`));
    }
    assert.match(read('index.html'), new RegExp(`id="view-${view}"`));
  }
});

test('a program, a root domain, an address and a count lead one level down', async () => {
  const p = await page({ at: '/assets?tab=domains' });
  await p.link('/assets?tab=domains&q=program%3D%3Dacme');
  assert.deepEqual([p.url(), p.part('as-q').value], ['/assets?tab=domains&q=program%3D%3Dacme', 'program==acme']);
  await p.link('/assets?tab=subdomains&q=root_domain%3D%3Dexample.com'); // the live ones
  assert.equal(p.lists().at(-1), 'tab=subdomains&q=root_domain==example.com&live=1&page=1&size=50');
  await p.link('/assets?tab=subdomains&q=ip%3D%3D192.0.2.7&live=0');
  assert.equal(p.lists().at(-1), 'tab=subdomains&q=ip==192.0.2.7&page=1&size=50', 'dead ones too');
  assert.equal(p.visited.length, 4, 'each is a step for Back');
  const e = await p.link('/assets?tab=subdomains&q=ip%3D%3D192.0.2.7&live=0', { metaKey: true });
  assert.deepEqual([e.stopped, p.visited.length], [undefined, 4], 'a new tab is the browser\'s');
  const q = await page({ at: '/assets?tab=domains', rows: { domains: { domain: 'example.com', programs: [{ platform: 'h1', handle: '', name: 'Acme "Pay" (EU)' }] } } });
  await q.link('/assets?tab=domains&q=program%3D%3D%22Acme+Pay+%28EU%29%22');
  assert.equal(q.part('as-q').value, 'program=="Acme Pay (EU)"', 'spaces and brackets go into quotes');
});

test('programs of one company with the same name go by their handles', async () => {
  const names = ['acme', 'acme-mobile', 'acme'].map((handle) => ({ platform: 'bc', handle, name: 'Acme' }));
  const p = await page({ at: '/assets?tab=domains', rows: { domains: { domain: 'example.com', programs: [...names, { platform: 'h1', handle: 'duff', name: 'Duff Bank' }] } } });
  assert.match(p.text(), /example\.com acme , acme-mobile , Duff Bank /);
});

test('Back leads to the row it was left at', async () => {
  const p = await page({ at: '/assets?tab=domains' });
  const table = p.part('as-table');
  table.scrollTop = 600;
  await p.link('/assets?tab=domains&q=program%3D%3Dacme');
  assert.equal(table.scrollTop, 0);
  p.history.back();
  await p.window.loadAssetsPage();
  assert.deepEqual([p.url(), table.scrollTop], ['/assets?tab=domains', 600]);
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
  await p.tab('endpoints');
  assert.equal(p.type('po'), '', 'an endpoint has no port');
  assert.equal(p.type('m'), 'method GET, POST, …');
  assert.equal(p.part('as-q').attrs['aria-expanded'], 'true');
  await p.key('Escape');
  assert.deepEqual([p.part('as-hints').hidden, p.part('as-q').attrs['aria-expanded'], p.part('as-q').value], [true, 'false', 'm']);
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
  const q = await page({ at: '/assets?tab=endpoints&q=port%3D%3D22', answers: { list: { total: 0, items: [], ignored: ['port'] } } });
  assert.deepEqual([q.part('as-note').textContent, q.text()], ['This tab does not know: port', 'No endpoint matches this search. Clear the search']);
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
  assert.match(all.text(), /^No domains tracked Launch a scan to start tracking domains, or import those of your programs from a platform\. Launch a scan$/);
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
  assert.deepEqual(p.menu(), ['Root pipeline', 'Run nuclei template', 'Import subdomains', 'Get subdomains from Chaos', 'Resolve missing CNAMEs', 'Copy all', 'Download', 'Assets of the hunts']);
  p.window.ImportPage = { chaos: () => p.went.push('chaos'), platform: () => p.went.push('platform') };
  for (const act of ['pipeline', 'nuclei', 'import', 'chaos', 'cnames']) await p.act(act);
  assert.deepEqual(p.went.splice(0), ['promptRootPipeline', 'openLaunchWizard nuclei', 'promptImportSubdomains', 'chaos', 'promptRetryCnames']);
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
  assert.deepEqual(p.menu(), ['Import from a platform', 'Copy all', 'Download', 'Assets of the hunts']);
  await p.act('platform');
  assert.deepEqual(p.went, ['platform']);
  const many = await page({ at: '/assets?tab=ports', total: 100001 });
  assert.deepEqual(many.menu(), ['Download', 'Assets of the hunts'], 'a list this long is a file');
  assert.deepEqual((await page({ tenant: true })).menu().slice(0, 2), ['Root pipeline', 'Import subdomains'], 'the scan over everything is the operator\'s');
  const none = await page({ at: '/assets?tab=ips', total: 0 });
  assert.deepEqual(none.menu(), ['Assets of the hunts']);
  none.window.HuntEnginePage = { open: (at) => none.went.push(at) };
  await none.act('hunts');
  assert.deepEqual(none.went, ['/function/assets/']);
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
  assert.deepEqual(p.asked, ['Remove "a b.example.com" from the database? This deletes subdomains, related scans (with their files), monitor history for this root, and the subdomain monitor target if present.']);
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
  assert.deepEqual([await press('ArrowRight'), await press('End'), await press('ArrowRight'), await press('ArrowLeft'), await press('Home')], ['ips', 'ports', 'domains', 'ports', 'domains']);
  assert.deepEqual([p.part('as-tab-domains').tabIndex, p.part('as-tab-domains').attrs['aria-selected'], p.part('as-tab-ports').tabIndex], [0, 'true', -1]);
  assert.equal(p.visited.length, 1, 'walking over the tabs fills no history');
  assert.equal(JSON.parse(p.store['as.counts']).ports, 329908);
  p.window.AssetsPage.clearSessionState();
  assert.deepEqual([p.html(), p.part('as-foot').hidden, p.store['as.counts']], ['', true, undefined]);
  (await page({ at: '/assets' })).window.AssetsPage.clearSessionState();
  assert.match(read('pages/dashboard-bootstrap.js'), /AssetsPage\.clearSessionState\(\)/);
});

test('news of a tab leaves what is being typed, and its search still runs', async () => {
  const p = await page({ at: '/assets?tab=domains' });
  p.type('bank');
  p.window.AssetsPage.update('domains');
  assert.equal(p.part('as-q').value, 'bank');
  await p.rest();
  assert.equal(p.lists().at(-1), 'tab=domains&q=bank&page=1&size=50');
});

test('Assets draws nothing and keeps its address to itself once another page is open', async () => {
  const p = await page({ at: '/assets?tab=domains' });
  const lists = p.lists().length;
  p.type('bank');
  p.window.state.view = 'scans';
  p.history.pushState(null, '', '/scans');
  await p.rest();
  await p.window.loadAssetsPage();
  p.window.AssetsPage.update('domains');
  assert.deepEqual([p.url(), p.lists().length], ['/scans', lists]);
});
