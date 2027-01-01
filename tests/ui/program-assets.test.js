// The tab Scope of Assets: what the platforms list, over all accounts.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { page, read, EVIL, now } = require('./assets-page.js');

const APP = { platform: 'ywh', handle: 'acme', program_name: 'Acme', url: 'https://example.com/programs/acme', asset: 'com.example.app', asset_type: 'GOOGLE_PLAY_APP_ID', type_class: 'android', in_scope: true, present: true, accounts: ['main', 'second'], updated_at: now - 7200 };
const FACETS = { platforms: [{ value: 'ywh', count: 3 }, { value: 'manual:h1', count: 2 }], types: [{ value: 'android', count: 4 }, { value: 'ip_range', count: 1 }], accounts: [{ value: 'main', count: 5 }] };

function open({ at = '/assets?tab=scope', assets = [APP], total = 5, facets = FACETS, ...more } = {}) {
  return page({ at, files: ['program-assets.js'], api: { '/api/programs/assets?': { assets, total, facets } }, ...more });
}
const asked = (p) => p.calls.filter((c) => c.startsWith('/api/programs/assets?')).map((c) => decodeURIComponent(c.split('?')[1]));

test('every asset with its type, its program and the accounts that see it', async () => {
  const p = await open();
  assert.equal(p.text(), 'Asset Type Scope Program Platform Accounts Updated com.example.app Android In scope Acme YesWeHack main, second 2h ago');
  assert.match(p.html(), /<a href="https:\/\/example\.com\/programs\/acme" target="_blank" rel="noopener noreferrer" aria-label="Open on the platform"/);
  assert.match(p.html(), /href="\/assets\?tab=programs&amp;platform=ywh&amp;handle=acme"/);
  const gone = await open({ assets: [{ ...APP, in_scope: false, present: false, accounts: [], type_class: 'ip_range', url: '' }] });
  assert.match(gone.text(), /com\.example\.app IP \/ CIDR Out of scope Removed Acme YesWeHack — 2h ago$/);
});

test('its filters, the search and the pages reach the API and the address', async () => {
  const p = await open({ total: 120 });
  assert.deepEqual(asked(p), ['limit=50&offset=0']);
  assert.equal(p.text('as-platform'), 'All platforms YesWeHack (3) HackerOne (2)');
  assert.equal(p.text('as-filter-menu'), 'Type All types Android (4) IP / CIDR (1) Scope In and out of scope In scope Out of scope Account All accounts main (5) Removed assets Leave out Show too Only these');
  for (const [key, value] of [['platform', 'ywh'], ['type', 'ios'], ['scope', 'out'], ['account', 'main'], ['present', 'all']]) await p.set(key, value);
  p.type('com.example');
  await p.key('Enter');
  await p.turn('as-next');
  assert.equal(asked(p).at(-1), 'platform=ywh&type=ios&scope=out&account=main&present=all&q=com.example&limit=50&offset=50');
  assert.equal(p.url(), '/assets?tab=scope&platform=ywh&type=ios&scope=out&account=main&present=all&q=com.example&page=2');
  assert.match(p.part('as-filter-menu').innerHTML, /<option value="ios" selected>iOS \(0\)/, 'a choice that is set stays in its list');
  const again = await open({ at: p.url(), total: 120 });
  assert.equal(asked(again)[0], asked(p).at(-1));
});

test('a member sees it like an admin; while nobody knows who is looking, nobody does', async () => {
  const member = await open({ me: { role: 'member' } });
  assert.deepEqual([asked(member).length, member.part('as-tab-scope').hidden], [1, false]);
  for (const me of [undefined, null, {}, { username: 'x' }]) {
    const p = await open({ setup: (q) => { q.window.state._me = me; } });
    assert.deepEqual([asked(p), p.part('as-tab-scope').hidden, p.url()], [[], true, '/assets?tab=subdomains']);
  }
  assert.match(read('pages/dashboard-bootstrap.js'), /ProgramAssetsPage\.clearSessionState\(\)/);
});

test('what platforms wrote stays text, and the mobile apps are a filter of it', async () => {
  const p = await open({ assets: [{ ...APP, asset: EVIL, handle: `a${EVIL}`, program_name: EVIL, platform: EVIL, asset_type: EVIL, type_class: EVIL, accounts: [EVIL], url: 'javascript:alert(1)' }], facets: { types: [{ value: EVIL, count: 1 }], platforms: [{ value: EVIL, count: 1 }], accounts: [{ value: EVIL, count: 1 }] } });
  for (const id of ['as-table', 'as-platform', 'as-filter-menu']) assert.doesNotMatch(p.part(id).innerHTML, /<img|href="javascript/, id);
  assert.equal((await open({ at: '/assets?tab=apps' })).url(), '/assets?tab=scope');
});

test('each part of Assets is loaded once, and after the page it belongs to', () => {
  const scripts = [...read('index.html').matchAll(/<script defer src="\/ui\/pages\/([\w-]+)\.js"><\/script>/g)].map((m) => m[1]);
  for (const name of ['assets', 'programs', 'program-assets', 'announcements', 'program-lookup', 'scope-autopilot', 'asset-import', 'own-program']) {
    assert.equal(scripts.filter((s) => s === name).length, 1, name);
    assert.ok(scripts.indexOf(name) >= scripts.indexOf('assets'), name);
  }
});

test('a search for a program that finds nothing says so', async () => {
  for (const results of [null, []]) {
    const p = await page({ files: ['program-lookup.js'], api: { '/api/assets/program-lookup': { query: EVIL, results }, '/api/assets/catalog-status': { programs: 3, domains: 9 } } });
    const form = { elements: { q: { value: EVIL, focus() {} } }, addEventListener(_, fn) { this.submit = fn; } };
    const found = { innerHTML: '' };
    p.window.AssetsPage.dialog = () => ({ isConnected: true, querySelector: (sel) => ({ form, '[data-pl-results]': found })[sel] || {} });
    await p.window.ProgramLookup.open();
    form.submit({ preventDefault() {} });
    await p.rest();
    assert.match(found.innerHTML, /^<p>No program found for “/);
    assert.doesNotMatch(found.innerHTML, /<img|search failed/);
  }
});

test('a program that takes no reports now is found, and marked', async () => {
  const at = { source: 'ywh', company: 'Acme', handle: 'acme', url: 'https://example.com/acme', match_type: 'domain', match_kind: 'exact', matched_domain: 'acme.example' };
  const results = [
    { ...at, in_scope: true }, { ...at, in_scope: true, status: 'paused' }, { ...at, source: 'bc', status: 'paused', old_scope: true },
    { ...at, source: 'h1', status: 'gone', old_scope: true }, { ...at, source: 'h1', match_type: 'keyword', status: 'closed' }, { ...at, source: 'it', match_type: 'keyword', status: EVIL },
    { ...at, match_kind: 'below', matched_domain: 'www.acme.example', in_scope_hosts: 1 }, { ...at, match_kind: 'below', matched_domain: 'www.acme.example', in_scope_hosts: 3 },
    { ...at, match_kind: 'below', matched_domain: 'dev.acme.example' },
  ];
  const p = await page({ files: ['program-lookup.js'], api: { '/api/assets/program-lookup': { query: 'acme.example', results }, '/api/assets/catalog-status': { programs: 3, domains: 9 } } });
  const form = { elements: { q: { value: 'acme.example', focus() {} } }, addEventListener(_, fn) { this.submit = fn; } };
  const found = { innerHTML: '' };
  p.window.AssetsPage.dialog = () => ({ isConnected: true, querySelector: (sel) => ({ form, '[data-pl-results]': found })[sel] || {} });
  await p.window.ProgramLookup.open();
  form.submit({ preventDefault() {} });
  await p.rest();
  const lines = found.innerHTML.split('<li>').slice(1).map((l) => l.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
  assert.deepEqual(lines, [
    'Acme YesWeHack lists acme.example In scope',
    'Acme YesWeHack Paused lists acme.example In scope',
    'Acme Bugcrowd Paused listed acme.example when its scope was last read',
    'Acme HackerOne No longer listed listed acme.example when its scope was last read',
    'Acme HackerOne Closed',
    'Acme Intigriti',
    'Acme YesWeHack lists www.acme.example Subdomain in scope',
    'Acme YesWeHack lists www.acme.example and 2 more in scope Subdomain in scope',
    'Acme YesWeHack lists dev.acme.example Subdomain out of scope',
  ]);
  assert.doesNotMatch(found.innerHTML, /<img|undefined/);
});
