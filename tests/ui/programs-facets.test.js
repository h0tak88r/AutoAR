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
