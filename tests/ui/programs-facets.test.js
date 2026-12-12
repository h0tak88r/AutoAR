const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

const PROGRAMS = [
  { platform: 'h1', handle: 'acme', name: 'Acme', state: 'public_mode', submission_state: 'open', offers_bounties: true, currency: 'usd',
    open_scope: true, started_at: new Date(Date.now() - 10 * 86400000).toISOString(), type_counts: { web: 4, ios: 2, android: 1 } },
  { platform: 'h1', handle: 'deskco', name: 'DeskCo', state: 'public_mode', submission_state: 'paused', offers_bounties: true, currency: 'usd',
    type_counts: { desktop: 3 } },
  { platform: 'ywh', handle: 'webonly', name: 'WebOnly', state: 'open', offers_bounties: false, type_counts: { web: 9 } },
];
PROGRAMS[0].paid_counts = { web: 4, ios: 0, android: 1 };
PROGRAMS[0].type_max_severity = { android: 'high' };
PROGRAMS[0].metrics = { currency: 'USD', bounty_min: 100, bounty_max: 15000, response_efficiency: 99, first_response_hours: 2, bounty_hours: 1905 };
PROGRAMS[1].metrics = { currency: 'USD', bounty_max: 2000, response_efficiency: 70, first_response_hours: 72, bounty_hours: 200 };

function setup() {
  const elements = {};
  const el = (id, value = '') => (elements[id] = { id, value, innerHTML: '', style: {}, setAttribute() {} });
  ['programs-container', 'programs-facets', 'programs-stats-bar', 'programs-watch-status', 'programs-halloffame',
    'programs-autopilot', 'programs-creds-filter', 'programs-scan-creds'].forEach((id) => el(id));
  el('programs-search', '');
  el('programs-policy-search', '');
  el('programs-platform-filter', 'all');
  const calls = [];
  const window = {
    state: { _me: { role: 'admin' }, view: 'programs' },
    emptyState: (_i, title) => `EMPTY:${title}`,
    uiIcon: () => '',
    showToast() {},
    apiFetch: async (url) => {
      calls.push(url);
      if (url.startsWith('/api/scope/programs')) return { programs: JSON.parse(JSON.stringify(PROGRAMS)), scope_included: true, warm: true };
      if (url.startsWith('/api/scope/program-policy-search')) return { keys: ['ywh|webonly'] };
      return {};
    },
    apiPost: async () => ({}),
  };
  const context = {
    console, URL, URLSearchParams, setTimeout, clearTimeout, Date, Set, Math, JSON, encodeURIComponent,
    window,
    document: { getElementById: (id) => elements[id] || null, addEventListener() {}, querySelectorAll: () => [] },
  };
  context.window.document = context.document;
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/programs.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return { page: context.window.ProgramsPage, elements, calls };
}

const rowsOf = (html) => (html.match(/data-prog-key="([^"]+)"/g) || []).map((m) => m.slice(15, -1));

test('asset-type chips filter programs and show per-type counts', async () => {
  const { page, elements } = setup();
  await page.loadPrograms();
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML).sort(), ['h1:acme', 'h1:deskco', 'ywh:webonly']);
  assert.match(elements['programs-facets'].innerHTML, /iOS<span[^>]*>1</);
  assert.match(elements['programs-facets'].innerHTML, /Desktop<span[^>]*>1</);

  page.toggleType('ios');
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML), ['h1:acme']);
  page.toggleType('desktop'); // any of the selected types
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML).sort(), ['h1:acme', 'h1:deskco']);
  assert.match(elements['programs-container'].innerHTML, /iOS 2/);
  assert.match(elements['programs-container'].innerHTML, /Desk 3/);

  page.toggleFlag('open'); // DeskCo is paused
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML), ['h1:acme']);
  page.clearFacets();
  assert.equal(rowsOf(elements['programs-container'].innerHTML).length, 3);
});

test('program flags: open scope, new, bounty', async () => {
  const { page, elements } = setup();
  await page.loadPrograms();
  page.toggleFlag('open_scope');
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML), ['h1:acme']);
  assert.match(elements['programs-container'].innerHTML, />Open scope</);
  assert.match(elements['programs-container'].innerHTML, />New</);
  page.clearFacets();
  page.toggleFlag('bounty');
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML).sort(), ['h1:acme', 'h1:deskco']);
});

test('policy search keeps only programs whose stored policy matches', async () => {
  const { page, elements, calls } = setup();
  await page.loadPrograms();
  elements['programs-policy-search'].value = 'no scanners';
  page.onPolicySearch();
  await new Promise((r) => setTimeout(r, 450));
  await new Promise((r) => setImmediate(r));
  assert.ok(calls.some((u) => u === '/api/scope/program-policy-search?q=no%20scanners'));
  assert.deepEqual(rowsOf(elements['programs-container'].innerHTML), ['ywh:webonly']);
  assert.match(elements['programs-facets'].innerHTML, /policy mentions/);
});

test('payout and speed filters use platform metrics', async () => {
  const { page, elements } = setup();
  await page.loadPrograms();
  const html = () => elements['programs-container'].innerHTML;
  assert.match(html(), /\$100–<strong>\$15k<\/strong>/);
  assert.match(html(), /99% · 2h/);
  page.setPayout(5000);
  assert.deepEqual(rowsOf(html()), ['h1:acme']);
  page.setPayout(5000); // toggles off
  assert.equal(rowsOf(html()).length, 3);
  page.toggleSpeed('fast_bounty');
  assert.deepEqual(rowsOf(html()), ['h1:deskco']);
  page.clearFacets();
  page.toggleSpeed('responsive');
  assert.deepEqual(rowsOf(html()), ['h1:acme']);
});

test('bounty-eligible switch counts only assets that pay', async () => {
  const { page, elements } = setup();
  await page.loadPrograms();
  const html = () => elements['programs-container'].innerHTML;
  page.toggleType('ios');
  assert.deepEqual(rowsOf(html()), ['h1:acme']);
  page.togglePaidOnly(); // acme's iOS apps are not bounty-eligible
  assert.equal(rowsOf(html()).length, 0);
  page.toggleType('ios');
  page.toggleType('android');
  assert.deepEqual(rowsOf(html()), ['h1:acme']);
  assert.match(html(), /1 pay a bounty, max severity high/);
  page.toggleType('android');
  page.toggleType('desktop'); // no per-asset terms: every asset of a bounty program counts
  assert.deepEqual(rowsOf(html()), ['h1:deskco']);
  page.toggleType('desktop');
  page.toggleType('web'); // WebOnly pays no bounty at all
  assert.deepEqual(rowsOf(html()), ['h1:acme']);
});
