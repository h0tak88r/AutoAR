const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
function load(overrides) {
  const context = Object.assign({
    console,
    URL,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    document: {},
    window: {},
  }, overrides || {});
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/program-assets.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return context.window.ProgramAssetsPage;
}

function domFixture(values) {
  const ids = [
    'program-assets-platform-filter', 'program-assets-scope-filter', 'program-assets-type-filter',
    'program-assets-account-filter', 'program-assets-present-filter', 'program-assets-search',
    'program-assets-container', 'program-assets-summary', 'program-assets-page-status',
    'program-assets-prev', 'program-assets-next', 'programs-tab-assets',
  ];
  const elements = {};
  ids.forEach((id) => {
    let value = String(values && values[id] !== undefined ? values[id] : (id.includes('present-filter') ? 'current' : (id.includes('search') || id.includes('container') || id.includes('summary') || id.includes('status') ? '' : 'all')));
    const el = {
      id, style: {}, disabled: false, innerHTML: '', textContent: '', className: '',
      setAttribute(name, val) { this[name] = String(val); },
    };
    Object.defineProperty(el, 'value', {
      get() { return value; },
      set(next) {
        const text = String(next);
        if (el.innerHTML && !el.innerHTML.includes(`value="${text}"`)) value = '';
        else value = text;
      },
    });
    elements[id] = el;
  });
  return { document: { getElementById: (id) => elements[id] || null }, elements };
}

function assetResponse(overrides) {
  return Object.assign({ assets: [], total: 0, limit: 100, offset: 0, facets: {} }, overrides || {});
}

test('asset query carries every cross-account inventory filter and bounded pagination', () => {
  const api = load();
  const query = api.buildAssetQuery({
    platform: 'h1', scope: 'out', type: 'ios', account: 'main', q: 'com.example.app',
    present: 'all', limit: 100, offset: 200,
  });
  assert.equal(query, 'platform=h1&scope=out&type=ios&account=main&q=com.example.app&present=all&limit=100&offset=200');
  assert.equal(api.buildAssetQuery({}), 'limit=100&offset=0');
  assert.equal(api.buildAssetQuery({ limit: 99999, offset: -5 }), 'limit=500&offset=0');
});

test('asset type labels cover mobile, desktop and infrastructure classes', () => {
  const api = load();
  assert.equal(api.typeLabel('ios'), 'iOS');
  assert.equal(api.typeLabel('android'), 'Android');
  assert.equal(api.typeLabel('desktop'), 'Desktop');
  assert.equal(api.typeLabel('source_code'), 'Source Code');
  assert.equal(api.typeLabel('ip_range'), 'IP / CIDR');
  assert.equal(api.typeLabel('other'), 'Other');
});

test('asset rows escape every untrusted field and reject javascript program links', () => {
  const api = load();
  const html = api.assetRowHTML({
    platform: 'h1', handle: 'acme<script>', program_name: '<img src=x onerror=alert(1)>',
    url: 'javascript:alert(1)', asset: '<svg onload=alert(1)>', asset_type: 'iOS"><script>alert(1)</script>',
    type_class: 'ios', in_scope: false, present: true, accounts: ['main<button>'],
    updated_at: '2026-12-03T09:00:00Z',
  });
  assert.ok(!html.includes('<img src=x'));
  assert.ok(!html.includes('<svg onload'));
  assert.ok(!html.includes('<script>alert'));
  assert.ok(!html.includes('href="javascript:'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(html.includes('main&lt;button&gt;'));
  assert.ok(html.includes('>OOS<'));
});

test('asset rows allow only http(s) program links and expose removed state', () => {
  const api = load();
  const html = api.assetRowHTML({
    platform: 'ywh', handle: 'acme', program_name: 'Acme', url: 'https://yeswehack.com/programs/acme',
    asset: 'com.acme.app', asset_type: 'GOOGLE_PLAY_APP_ID', type_class: 'android',
    in_scope: true, present: false, accounts: [], updated_at: Date.UTC(2026, 11, 3, 9, 0, 0) / 1000,
  });
  assert.ok(html.includes('href="https://yeswehack.com/programs/acme"'));
  assert.ok(html.includes('rel="noopener noreferrer"'));
  assert.ok(html.includes('>Removed<'));
  assert.ok(html.includes('>IN<'));
  assert.ok(html.includes('2026-12-03 09:00Z'), 'Unix seconds must not render as a 1970 date');
});

test('pagination state is deterministic at first, middle and final pages', () => {
  const api = load();
  const plain = (v) => JSON.parse(JSON.stringify(v));
  assert.deepEqual(plain(api.paginationState(250, 100, 0)), { start: 1, end: 100, prev: false, next: true });
  assert.deepEqual(plain(api.paginationState(250, 100, 100)), { start: 101, end: 200, prev: true, next: true });
  assert.deepEqual(plain(api.paginationState(250, 100, 200)), { start: 201, end: 250, prev: true, next: false });
  assert.deepEqual(plain(api.paginationState(0, 100, 0)), { start: 0, end: 0, prev: false, next: false });
});

test('members open the raw inventory tab like admins', () => {
  const { document, elements } = domFixture();
  let fetches = 0;
  let toast = '';
  const api = load({ document, window: {
    state: { _me: { role: 'member', username: 'mbr' } },
    apiFetch: async () => { fetches += 1; return assetResponse(); },
    showToast: (...args) => { toast = args.join(' '); },
  } });
  assert.equal(api.syncAccess(), true);
  assert.equal(elements['programs-tab-assets'].style.display, '');
  api.showAssets();
  assert.equal(toast, '');
  assert.equal(api.isActive(), true);
  assert.ok(fetches >= 1, 'the member view loads the inventory');
});

test('Programs view integrates the inventory without duplicate or non-deferred modules', () => {
  const html = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/index.html'), 'utf8');
  for (const name of ['targets', 'programs', 'program-assets', 'program-lookup']) {
    const tag = `<script defer src="/ui/pages/${name}.js"></script>`;
    assert.equal(html.split(tag).length - 1, 1, `${name} must load exactly once with defer`);
  }
  const view = html.slice(html.indexOf('<div class="view" id="view-programs">'), html.indexOf('<!-- /view-programs -->'));
  const mainEnd = view.indexOf('<!-- /programs-main-panel -->');
  const assetsStart = view.indexOf('<div id="programs-assets-panel"');
  assert.ok(mainEnd > 0 && assetsStart > mainEnd, 'asset panel must be a sibling of the Programs panel');
  assert.ok(view.slice(0, mainEnd).includes('id="programs-container"'));
  for (const id of ['program-assets-platform-filter', 'program-assets-scope-filter', 'program-assets-type-filter', 'program-assets-account-filter', 'program-assets-present-filter']) {
    assert.ok(view.includes(`id="${id}"`), id);
  }
  // Program Lookup lives in the Programs view as the "Find program" tab.
  for (const id of ['programs-tab-lookup', 'programs-lookup-panel', 'plookup-search', 'plookup-results']) {
    assert.ok(view.includes(`id="${id}"`), `${id} is in the Programs view`);
  }
  assert.equal(html.includes('id="view-program-lookup"'), false, 'no separate Program Lookup view');
});

test('Programs navigation and global Refresh stay read-only on the inventory tab', () => {
  const source = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages/programs.js'), 'utf8');
  assert.ok(source.includes('window.ProgramAssetsPage.syncAccess();'));
  assert.ok(/async function loadPrograms\(force = false\) \{[\s\S]{0,180}if \(window\.ProgramAssetsPage\?\.isActive\(\)\) return window\.ProgramAssetsPage\.loadAssets\(\);/.test(source));
  assert.match(source, /function refreshNow\(\) \{\s*if \(window\.ProgramAssetsPage\) window\.ProgramAssetsPage\.syncAccess\(\);\s*if \(window\.ProgramAssetsPage\?\.isActive\(\)\) return window\.ProgramAssetsPage\.loadAssets\(\);/);
});

test('an out-of-range page refetches the last valid page and honors the server limit', async () => {
  const { document, elements } = domFixture();
  const calls = [];
  const responses = [
    assetResponse({ total: 50, offset: 100 }),
    assetResponse({ total: 50, limit: 50, assets: [{
      platform: 'h1', handle: 'acme', program_name: 'Acme', asset: 'app.acme.com',
      asset_type: 'URL', type_class: 'web', in_scope: true, present: true, accounts: [], updated_at: 1,
    }] }),
  ];
  const api = load({ document, window: {
    state: { _me: { role: 'admin' } },
    apiFetch: async (url) => { calls.push(url); return responses.shift(); },
  } });
  await api.nextPage();
  assert.equal(calls.length, 2, 'an empty out-of-range response must trigger one corrected request');
  assert.match(calls[0], /limit=100&offset=100/);
  assert.match(calls[1], /limit=100&offset=0/);
  assert.equal(elements['program-assets-page-status'].textContent, '1–50 of 50');
  const plain = (v) => JSON.parse(JSON.stringify(v));
  assert.deepEqual(plain(api.paginationState(50, 100, 100)), { start: 1, end: 50, prev: false, next: false });

  responses.push(assetResponse({ total: 120, limit: 50 }), assetResponse({ total: 120, limit: 50, offset: 50 }));
  await api.loadAssets();
  await api.nextPage();
  assert.match(calls.at(-1), /limit=50&offset=50/, 'pagination must use the limit returned by the server');
});

test('facets retain the selected account and expose dynamic platforms without a refetch mismatch', async () => {
  const { document, elements } = domFixture({ 'program-assets-account-filter': 'main' });
  const calls = [];
  const response = assetResponse({ facets: {
    accounts: [], platforms: [{ value: 'manual:h1', count: 2 }], scopes: [], types: [],
  } });
  const api = load({ document, window: {
    state: { _me: { role: 'admin' } },
    apiFetch: async (url) => { calls.push(url); return response; },
  } });
  await api.loadAssets();
  await api.loadAssets();
  assert.equal(calls.length, 2);
  calls.forEach((url) => assert.match(url, /account=main/));
  assert.equal(elements['program-assets-account-filter'].value, 'main');
  assert.match(elements['program-assets-account-filter'].innerHTML, /value="main"[^>]*>main \(0\)/);
  assert.match(elements['program-assets-platform-filter'].innerHTML, /value="manual:h1"/);
});

test('unknown sessions fail closed and clear cached admin inventory', () => {
  const { document, elements } = domFixture();
  elements['program-assets-container'].innerHTML = 'cached private rows';
  let fetches = 0;
  const api = load({ document, window: {
    state: {},
    apiFetch: async () => { fetches += 1; return assetResponse(); },
    showToast() {},
  } });
  assert.equal(api.syncAccess(), false);
  assert.equal(elements['programs-tab-assets'].style.display, 'none');
  assert.equal(elements['program-assets-container'].innerHTML, '');
  api.showAssets();
  assert.equal(fetches, 0);
  assert.equal(api.isActive(), false);
});

// A height-capped column flex list shrinks overflow:hidden rows to nothing
// unless they opt out: 78 scope assets rendered as an empty box.
test('program drawer list rows never shrink to zero height', () => {
  const src = require('node:fs').readFileSync(require('node:path').resolve(__dirname, '../../internal/api/ui/pages/programs.js'), 'utf8');
  for (const v of ['assets', 'discSample']) {
    assert.match(src, new RegExp('\\$\\{' + v + '\\.map\\(\\(\\w\\) => `<div style="flex-shrink:0;'));
  }
});
