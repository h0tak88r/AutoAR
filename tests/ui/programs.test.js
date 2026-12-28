// The tab Programs of Assets: the programs of all platforms in one list, with what our
// database has of them, and one menu of filters.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { page, read, EVIL } = require('./assets-page.js');

const DAY = 86400000;
const LISTED = [
  { platform: 'h1', handle: 'acme', name: 'Acme', url: 'https://example.com/acme', state: 'public_mode', submission_state: 'open', offers_bounties: true, currency: 'usd', latest_target: 'api.example.com', latest_target_updated_at: '2026-12-01T00:00:00Z',
    open_scope: true, started_at: new Date(Date.now() - 10 * DAY).toISOString(), type_counts: { web: 4, ios: 2, android: 1 }, paid_counts: { web: 4, ios: 0, android: 1 }, type_max_severity: { android: 'high' },
    metrics: { currency: 'USD', bounty_min: 100, bounty_max: 15000, response_efficiency: 99, first_response_hours: 2, bounty_hours: 1905 } },
  { platform: 'h1', handle: 'deskco', name: 'DeskCo', state: 'public_mode', submission_state: 'paused', offers_bounties: true, currency: 'usd', type_counts: { desktop: 3 },
    metrics: { currency: 'USD', bounty_max: 2000, response_efficiency: 70, first_response_hours: 72, bounty_hours: 200 } },
  { platform: 'ywh', handle: 'webonly', name: 'WebOnly', state: 'open', offers_bounties: false, type_counts: { web: 9 } },
];
const STORED = [
  { platform: 'h1', handle: 'acme', name: 'Acme', domains: 4, subdomains: 91234, live: 120, scope_total: 7 },
  { platform: 'it', handle: 'gone', name: 'Gone', domains: 1, subdomains: 0, live: 0, scope_total: 2 },
];
const answer = (more) => ({ programs: LISTED, scope_included: true, warm: true, ...more });

// open shows the tab. more.api replaces what the server says.
function open({ at = '/assets?tab=programs', api = {}, ...more } = {}) {
  return page({
    at, files: ['programs.js'],
    api: {
      '/api/scope/programs?': answer(), '/api/assets?tab=programs': { items: STORED, total: STORED.length }, '/api/scope/program-policy-search': { keys: ['ywh|webonly'] },
      '/api/credentials': { credentials: [{ platform: 'h1', program_slug: 'deskco', status: 'claimed', account_label: 'main' }] },
      '/api/programs/decisions': { decisions: [{ platform: 'ywh', handle: 'webonly', decision: 'refused', reason: 'no bounty' }] }, '/api/programs/intel': { programs: [] }, ...api,
    },
    ...more,
  });
}
// The programs of the table, by their handles.
const shown = (p) => [...p.html().matchAll(/<a href="\/assets\?tab=programs&amp;platform=\w+&amp;handle=([\w-]+)">/g)].map((m) => m[1]);
const filters = (p) => p.text('as-filter-menu');

test('one list: the platforms\' programs, with our domains and subdomains, and those only we still have', async () => {
  const p = await open();
  await p.rest();
  assert.deepEqual(shown(p), ['acme', 'deskco', 'gone', 'webonly'], 'the newest asset first, then by name');
  assert.match(p.text(), /^Program State Assets Domains Subdomains Live Newest asset ↓ Payout Speed Acme H1 New Public 7 iOS 2 Android 1 4 91,234 120 \S+ ago api\.example\.com \$100– \$15k 99% · 2h/);
  assert.match(p.text(), /DeskCo H1 1 creds Paused 3 Desktop 3 — — — — \$2k 70% · 3d/);
  assert.match(p.text(), /WebOnly YWH Refused Open 9 — — — — — —/);
  assert.match(p.text(), /Gone IT — 2 1 0 0 — — —/);
  assert.match(p.html(), /title="1 Android in scope: 1 pay a bounty, max severity high"/);
  assert.equal(p.part('as-tab-programs').querySelector('.fx-n').textContent, '4');
  for (const href of ['/assets?tab=domains&q=program%3D%3Dacme', '/assets?tab=subdomains&q=program%3D%3Dacme&live=0', '/assets?tab=subdomains&q=program%3D%3Dacme']) assert.ok(p.html().includes(`href="${p.window.esc(href)}"`), href);
  await p.link('/assets?tab=domains&q=program%3D%3Dacme');
  assert.equal(p.url(), '/assets?tab=domains&q=program%3D%3Dacme');
});

test('a click on a heading sorts, a second one turns it around, and the address knows', async () => {
  const p = await open();
  await p.sort('name');
  assert.deepEqual(shown(p), ['acme', 'deskco', 'gone', 'webonly']);
  await p.sort('-name');
  assert.deepEqual([shown(p), p.url()], [['webonly', 'gone', 'deskco', 'acme'], '/assets?tab=programs&sort=-name']);
  await p.sort('-payout');
  assert.deepEqual(shown(p).slice(0, 2), ['acme', 'deskco']);
  assert.match(p.html(), /aria-sort="descending"><button type="button" data-as-sort="payout">Payout/);
});

test('every filter is in the one menu, says how many it would leave, and is in the address', async () => {
  const p = await open();
  await p.rest();
  assert.equal(filters(p), 'Assets Web 2 API 0 iOS 1 Android 1 Desktop 1 Source code 0 Hardware 0 Smart contract 0 AI model 0 IP / CIDR 0 Other 0 '
    + 'Program Pays bounties 2 Accepts reports 2 Open scope 1 Safe harbor 0 Fast payments 0 New in the last 90 days 1 Speed Answers 90% or more 1 First reply in a day 1 Bounty in 30 days 1 '
    + 'Count Only assets that pay Top bounty Any 1k or more (2) 5k or more (1) 10k or more (1) 25k or more (0) Words in the policy Test credentials All programs Has credentials Claimed, usable now Requested, pending');
  assert.equal(p.text('as-platform'), 'All platforms HackerOne (2) Intigriti (1) YesWeHack (1)');
  assert.equal(p.part('as-filters-n').textContent, '');
  await p.set('type', 'ios', true);
  assert.deepEqual(shown(p), ['acme']);
  await p.set('type', 'desktop', true); // any of the chosen types
  assert.deepEqual(shown(p), ['acme', 'deskco']);
  await p.set('flag', 'open', true); // DeskCo is paused
  assert.deepEqual([shown(p), p.part('as-filters-n').textContent, p.url()], [['acme'], 2, '/assets?tab=programs&type=ios%2Cdesktop&flag=open']);
  assert.equal(p.visited.length, 1, 'filters are no steps for Back');
  await p.set('platform', 'ywh');
  assert.equal(p.text(), 'No program matches these filters. Clear them');
  await p.act('unfilter');
  assert.deepEqual([shown(p), p.url()], [['webonly'], '/assets?tab=programs&platform=ywh'], 'the platform beside the search box stays');
  await p.set('platform', '');
  assert.equal(shown(p).length, 4);
  const again = await open({ at: '/assets?tab=programs&type=ios%2Cdesktop&flag=open' });
  assert.deepEqual(shown(again), ['acme']);
  assert.match(again.part('as-filter-menu').innerHTML, /value="ios" checked/);
});

test('payout, speed, credentials and "only assets that pay"', async () => {
  const p = await open();
  await p.set('payout', '5000');
  assert.deepEqual(shown(p), ['acme']);
  await p.set('payout', '');
  await p.set('speed', 'fast_bounty', true);
  assert.deepEqual(shown(p), ['deskco']);
  await p.set('speed', 'fast_bounty', false);
  await p.set('creds', 'claimed');
  assert.deepEqual(shown(p), ['deskco']);
  await p.set('creds', '');
  await p.set('type', 'ios', true);
  await p.set('paid', '1', true); // acme's iOS apps are not worth a bounty
  assert.deepEqual(shown(p), []);
  await p.set('type', 'ios', false);
  await p.set('type', 'android', true);
  assert.deepEqual(shown(p), ['acme']);
  await p.set('type', 'android', false);
  await p.set('type', 'desktop', true); // no terms per asset: every asset of a bounty program counts
  assert.deepEqual(shown(p), ['deskco']);
  await p.set('type', 'desktop', false);
  await p.set('type', 'web', true); // WebOnly pays no bounty at all
  assert.deepEqual(shown(p), ['acme']);
});

test('words in the policy are looked for by the server', async () => {
  const p = await open();
  await p.set('policy', ' no scanners ');
  assert.ok(p.calls.includes('/api/scope/program-policy-search?q=no%20scanners'));
  assert.deepEqual(shown(p), ['webonly']);
  await p.sort('name');
  assert.equal(p.calls.filter((c) => c.includes('policy-search')).length, 1, 'once for the same words');
});

test('a list that is not there yet is loading; after a moment our own programs are shown', async () => {
  let come;
  const p = await open({ api: { '/api/scope/programs?': () => new Promise((r) => { come = r; }), '/api/assets?tab=programs': () => new Promise(() => {}) }, setup: (q, ctx) => { ctx.window.loadAssetsPage = ((load) => () => { load(); })(ctx.window.loadAssetsPage); } });
  await p.rest();
  assert.equal(p.text(), 'Loading…');
  come(answer());
  await p.rest();
  assert.deepEqual(shown(p).length, 3);
  const own = await open({ api: { '/api/scope/programs?': () => new Promise(() => {}) } });
  assert.deepEqual(shown(own), ['acme', 'gone']);
});

test('a platform that gave nothing is named, the credentials are not blamed', async () => {
  const failed = { h1: 'timeout', bc: 'error' };
  const nobody = { '/api/assets?tab=programs': { items: [], total: 0 } };
  const none = await open({ api: { ...nobody, '/api/scope/programs?': answer({ programs: [], failed }) } });
  assert.equal(none.text(), 'No programs loaded HackerOne did not answer in time. Bugcrowd could not be read. Try again in a few minutes.');
  const some = await open({ api: { '/api/scope/programs?': answer({ failed }) } });
  assert.equal(some.part('as-note').textContent, 'HackerOne did not answer in time. Bugcrowd could not be read.');
  await some.set('platform', 'ywh');
  assert.equal(some.part('as-note').textContent, '');
  const empty = await open({ api: { ...nobody, '/api/scope/programs?': answer({ programs: [] }) } });
  assert.match(empty.text(), /^No programs yet They come from your accounts on the platforms\. Open Settings$/);
  const member = await open({ me: { role: 'member' }, api: { ...nobody, '/api/scope/programs?': answer({ programs: [] }) } });
  assert.match(member.text(), /which an admin adds\.$/, 'Settings is not theirs');
});

test('without the platforms our own programs are listed; without both it says why', async () => {
  const down = () => { throw new Error('HTTP 502'); };
  const p = await open({ api: { '/api/scope/programs?': down } });
  assert.deepEqual([shown(p), p.part('as-note').textContent], [['acme', 'gone'], 'The platforms could not be read: HTTP 502.']);
  const both = await open({ api: { '/api/scope/programs?': down, '/api/assets?tab=programs': down } });
  assert.match(both.text(), /could not be loaded: HTTP 502\. Try again/);
});

test('the old addresses lead here, and one that names a program opens it once', async () => {
  const detail = () => { throw new Error('busy'); };
  const p = await open({ at: '/programs?platform=h1&handle=acme', api: { '/api/scope/program-detail?': detail } });
  await p.rest();
  const asked = () => p.calls.filter((c) => c.startsWith('/api/scope/program-detail?'));
  assert.deepEqual([asked(), p.url(), shown(p).length], [['/api/scope/program-detail?platform=h1&handle=acme&name=Acme'], '/assets?tab=programs', 4], 'out of the whole list');
  assert.match(body(drawer(p)[0]), /role="alert">This program could not be shown: busy</);
  await p.window.loadAssetsPage();
  assert.equal(asked().length, 1, 'a Refresh does not open it again');
  const gone = await open({ at: '/assets?tab=programs&platform=it&handle=nobody' });
  await gone.rest();
  assert.match(gone.toasts.join(), /Program not found/);
  const claimed = await open({ at: '/credentials' });
  assert.deepEqual([claimed.url(), shown(claimed)], ['/assets?tab=programs&creds=claimed', ['deskco']]);
  const found = await open({ at: '/ui/programs?program=webonly' });
  assert.deepEqual([found.url(), shown(found)], ['/assets?tab=programs&q=webonly', ['webonly']]);
});

// drawer is the program window: is it open, and what stands in it.
const drawer = (p) => p.layers.filter((l) => l.className === 'tri-overlay' && !l.removed);
const body = (l) => l.querySelector('.tri-dbody').innerHTML;

test('a click anywhere on a row opens the program at once, before the server answers', async () => {
  let answered;
  const p = await open({ api: { '/api/scope/program-detail?': () => new Promise((r) => { answered = r; }) } });
  await p.rest();
  await p.row(0);
  assert.equal(drawer(p).length, 1, 'open while the server still thinks');
  assert.match(drawer(p)[0].innerHTML, /tri-dtitle">Acme<[\s\S]*Loading…/);
  drawer(p)[0].on.click({ target: drawer(p)[0] });
  assert.equal(drawer(p).length, 1, 'the second click of a double click does not close it');
  answered({ assets: ['api.example.com'], findings: { count: 0, recent: [] } });
  await p.rest();
  assert.match(body(drawer(p)[0]), /Scope \/ assets \(1\)[\s\S]*api\.example\.com/);
  await p.row(1);
  assert.equal(drawer(p).length, 1, 'one program at a time');
  assert.match(drawer(p)[0].innerHTML, /tri-dtitle">DeskCo</);
  p.fire('keydown', { key: 'Escape', stopPropagation() {} });
  assert.equal(drawer(p).length, 0);
  answered({ assets: [] });
  await p.rest();
  assert.equal(drawer(p).length, 0, 'a late answer opens nothing again');
});

test('a program with findings is drawn, with their state', async () => {
  const recent = [{ id: 1, title: 'Open admin', severity: 'high', stage: 'reportable' }, { id: 2, title: 'Old one', severity: 'low', stage: 'something-new' }, { id: 3, title: 'Sent', severity: 'info', stage: 'reported' }];
  const p = await open({ api: { '/api/scope/program-detail?': { assets: [], findings: { count: 3, recent } } } });
  await p.rest();
  await p.row(0);
  await p.rest();
  const html = body(drawer(p)[0]);
  assert.doesNotMatch(html, /Loading…|could not be shown/);
  assert.match(html, /Open admin[\s\S]*>Confirmed<[\s\S]*Old one[\s\S]*Sent[\s\S]*>Reported<[\s\S]*View all 3 in Findings/);
});

test('a program that cannot be shown says why, and Try again asks once more', async () => {
  let fail = true;
  const p = await open({ api: { '/api/scope/program-detail?': () => { if (fail) throw new Error('HTTP 502 <b>'); return { assets: ['api.example.com'], findings: { count: 0, recent: [] } }; } } });
  await p.rest();
  await p.row(0);
  await p.rest();
  const box = drawer(p)[0].querySelector('.tri-dbody');
  assert.match(box.innerHTML, /role="alert">This program could not be shown: HTTP 502 &lt;b&gt;<[\s\S]*data-pd-again>Try again</);
  fail = false;
  box.on.click({ target: { closest: (sel) => (sel === '[data-pd-again]' ? {} : null) } });
  await p.rest();
  assert.equal(drawer(p).length, 1);
  assert.match(body(drawer(p)[0]), /api\.example\.com/);
  // An answer that the page cannot draw is no reason to keep "Loading…" either.
  const odd = await open({ api: { '/api/scope/program-detail?': { assets: [], findings: { count: 1, recent: [null] } } } });
  await odd.rest();
  await odd.row(0);
  await odd.rest();
  assert.match(body(drawer(odd)[0]), /This program could not be shown: /);
});

// copyAll presses Copy all in the open drawer.
const copyAll = (p) => drawer(p)[0].on.click({ target: { closest: (sel) => (sel === '[data-act]' ? { getAttribute: () => 'copy' } : null) } });

test('Copy all takes the scope, what is out of it, the policy and the rest as text', async () => {
  const detail = {
    assets: ['*.example.com', 'com.example.app'], out_of_scope: ['blog.example.com'],
    metrics: { currency: 'USD', bounty_min: 100, bounty_max: 15000, bounty_table: { low: 100, critical: 15000 }, response_efficiency: 99.4, first_response_hours: 0.5, reports_24h: 0, user_agent: 'acme-hunter', vpn_required: false, qualifying: ['IDOR'], non_qualifying: ['Self-XSS'] },
    discovered: { total: 1234, roots: [{ domain: 'example.com', count: 1234 }], sample: ['a.example.com'] },
    findings: { count: 9, recent: [{ id: 1, title: 'Open <admin>', severity: 'high', stage: 'reportable' }] },
    intel: { labels: ['fast-triage'], note: 'Answers at night.', evidence: [{ url: 'https://example.com/r/1', outcome: 'paid' }] },
    credentials: { auto_claim: false },
  };
  let policy;
  const p = await open({ api: { '/api/scope/program-detail?': detail, '/api/scope/program-policy?': () => new Promise((r) => { policy = r; }) } });
  await p.rest();
  await p.row(0);
  assert.match(drawer(p)[0].innerHTML, /data-act="copy"[^>]* disabled>[\s\S]*?Copy all</, 'nothing to copy while it loads');
  await p.rest();
  assert.equal(drawer(p)[0].querySelector('[data-act="copy"]').disabled, false);
  copyAll(p);
  await p.rest();
  assert.equal(p.went.length, 0, 'it waits for the policy');
  policy({ url: 'https://example.com/acme/policy', text: 'Be nice.\n\nNo <DoS>.' });
  await p.rest();
  assert.equal(p.went.length, 1);
  const text = p.went[0].replace(/^copy /, '');
  assert.equal(text.replace(/(Launched|Latest scope change): [\d-]+/g, '$1: DAY'), `# Acme
- Platform: HackerOne
- Handle: acme
- Address: https://example.com/acme
- State: Public
- Bounty: yes · USD
- Safe harbor: no
- Assets by type: Web 4, iOS 2, Android 1
- Open scope: yes, any owned asset
- Launched: DAY
- Latest scope change: DAY

## In scope (2)
- *.example.com
- com.example.app

## Out of scope (1)
- blog.example.com

## Payout, speed & volume
- Low: $100
- Critical: $15k
- Range: $100 – $15k
- Response efficiency: 99%
- First response: <1h
- Last 24 h: 0

## Testing rules
- Required User-Agent: acme-hunter
- VPN: not required

## Accepted bug classes
- IDOR

## Not accepted
- Self-XSS

## Policy
https://example.com/acme/policy
Be nice.

No <DoS>.

## Discovered subdomains (1,234)
- example.com: 1,234

## Findings (9, the newest 1)
- high · Open <admin> · Confirmed

## Labels & notes
Labels: fast-triage
Answers at night.
- https://example.com/r/1 · paid
`);
  assert.deepEqual(p.toasts, ['success | Copied | Acme: scope, policy and the rest.']);
});

test('Copy all without a policy says so, and never takes credentials along', async () => {
  const p = await open({ api: {
    '/api/scope/program-detail?': { assets: [], findings: { count: 0, recent: [] } }, '/api/scope/program-policy?': () => { throw new Error('HTTP 502'); },
    '/api/credentials': { credentials: [{ id: 5, platform: 'h1', program_slug: 'deskco', status: 'claimed', account_label: 'main', pool_name: 'testers', has_secret: true }] },
  } });
  await p.rest();
  await p.row(1);
  await p.rest();
  assert.match(body(drawer(p)[0]), /testers/, 'the panel shows them');
  copyAll(p);
  await p.rest();
  assert.match(p.went[0], /^copy # DeskCo\n[\s\S]*## Policy\nIt could not be loaded\.\n/);
  assert.doesNotMatch(p.went[0], /testers|main|In scope|Findings|undefined|null|NaN/);
  assert.match(p.toasts[0], /The policy could not be loaded/);
  p.window.copyToClipboard = async () => { throw new Error('not allowed'); };
  copyAll(p);
  await p.rest();
  assert.equal(p.toasts[1], 'error | Not copied | not allowed');
});

test('news does not take the row away while it is being clicked', async () => {
  const p = await open();
  await p.rest();
  const before = p.html();
  p.part('as-table').on.pointerdown();
  p.part('as-table').innerHTML = 'the row under the finger';
  p.window.AssetsPage.update('programs');
  await p.rest();
  assert.equal(p.html(), 'the row under the finger');
  p.fire('pointerup');
  await p.rest();
  assert.equal(p.html(), before, 'after the release the news is there');
});

test('the tools of the page are in its menu; stored credentials are the admin\'s', async () => {
  const tools = ['Find a program', 'Sync catalog', 'Scan credentials', 'Scope watch', 'Scope autopilot', 'Hall of Fame', 'Copy all', 'Download', 'Assets of the hunts'];
  const p = await open();
  assert.deepEqual(p.menu(), tools);
  await p.set('platform', 'h1');
  await p.act('copy');
  assert.deepEqual(p.went, ['copy acme\ndeskco']);
  const opened = [];
  const old = await open({ at: '/program-lookup', setup: (_, ctx) => { ctx.window.ProgramLookup = { open: () => opened.push('lookup') }; } });
  assert.deepEqual([old.url(), opened], ['/assets?tab=programs', ['lookup']], 'the page of the search is a dialog now');
  const member = await open({ me: { role: 'member' } });
  assert.deepEqual(member.menu(), tools.filter((name) => name !== 'Scan credentials'));
  assert.doesNotMatch(filters(member), /credentials/);
  assert.equal(member.calls.includes('/api/credentials'), false);
});

test('what platforms wrote stays text', async () => {
  const bad = { platform: 'h1', handle: `a${EVIL}`, name: `Acme${EVIL}`, url: 'javascript:alert(1)', state: EVIL, latest_target: EVIL, type_counts: { ios: 1 }, metrics: { bounty_max: 5, currency: EVIL } };
  const p = await open({ api: { '/api/scope/programs?': answer({ programs: [bad] }), '/api/assets?tab=programs': { items: [], total: 0 }, '/api/programs/decisions': { decisions: [{ ...bad, decision: EVIL, reason: EVIL }] } } });
  await p.rest();
  assert.ok(p.text().includes('&lt;img'));
  assert.doesNotMatch(p.html(), /<img|href="javascript/);
});

// A height-capped column flex list shrinks overflow:hidden rows to nothing
// unless they opt out: 78 scope assets rendered as an empty box.
test('the drawer\'s list rows never shrink to zero height', () => {
  for (const v of ['assets', 'discSample']) assert.match(read('pages/programs.js'), new RegExp('\\$\\{' + v + '\\.map\\(\\(\\w\\) => `<div style="flex-shrink:0;'));
});

test('a link to a program does not wait for slow platforms, and opens nothing over another page', async () => {
  for (const view of ['assets', 'scans']) {
    const details = [];
    let state;
    await open({
      at: '/assets?tab=programs&platform=it&handle=gone', setup: (q) => { state = q.window.state; },
      api: { '/api/scope/programs?': () => new Promise(() => { setTimeout(() => { state.view = view; }, 1); }), '/api/scope/program-detail': (url) => { details.push(url); throw new Error('seen'); } },
    });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(details.length, view === 'assets' ? 1 : 0, view);
  }
});

test('one letter in the policy search is not asked for, and two are', async () => {
  const p = await open();
  await p.set('policy', 'x');
  assert.equal(p.calls.filter((c) => c.includes('policy-search')).length, 0);
  assert.equal(shown(p).length, 4, 'the list stays');
  await p.set('policy', 'xy');
  assert.equal(p.calls.filter((c) => c.includes('policy-search')).length, 1);
});

test('words are only words where a tab has no fields', async () => {
  const p = await open();
  assert.equal(p.type('acme o'), '');
});

test('a platform without an account is named', async () => {
  const p = await open({ api: { '/api/scope/programs?': answer({ has_h1_token: true, has_bc_token: false, has_it_token: false }) } });
  await p.rest();
  assert.match(p.part('as-note').textContent, /No account: Bugcrowd, Intigriti\./);
});

test('the filter for credentials is an admin\'s', async () => {
  const member = await open({ at: '/credentials', me: { role: 'member' } });
  assert.doesNotMatch(member.url(), /creds/);
  assert.match((await open({ at: '/credentials' })).url(), /creds=claimed/);
});

// ownForm opens the form of a program of our own and gives its fields the values.
async function ownForm(p, press, values = {}) {
  await press();
  await p.rest();
  const layer = p.layers.filter((l) => l.className === 'ff-overlay').at(-1);
  const box = layer.querySelector('.as-dialog-body');
  const form = box.querySelector('form');
  form.elements = Object.fromEntries(['name', 'platform', 'url', 'in_scope', 'out_of_scope', 'rules'].map((key) => [key, { value: values[key] || '', focus() { form.went = key; } }]));
  return { layer, box, form, error: form.querySelector('.ff-err'), send: async () => { await form.on.submit({ preventDefault() {} }); await p.rest(); } };
}

test('Add program stores one that no platform gives us, and opens it at once', async () => {
  const saved = { platform: 'manual', handle: 'acme_private', name: 'Acme Private', in_scope: 2, out_of_scope: 1 };
  let refuse = true;
  const p = await open({
    me: { role: 'member' }, files: ['programs.js', 'own-program.js'],
    api: { '/api/scope/program-detail?': { assets: [], findings: { count: 0, recent: [] } }, 'POST /api/programs/own': () => { if (refuse) throw new Error('AutoAR has this program already: <b>Acme</b>.'); return saved; } },
  });
  await p.rest();
  assert.deepEqual([p.part('as-main').hidden, p.part('as-main').textContent], [false, 'Add program']);
  const f = await ownForm(p, () => p.act('main'), { name: ' Acme Private ', platform: 'Self-hosted', url: 'https://example.com/security', out_of_scope: 'blog.example.com', rules: 'No scanners' });
  assert.match(f.layer.innerHTML, /<h2>Add program</);
  assert.doesNotMatch(f.box.innerHTML, /data-op-delete/);
  await f.send();
  assert.deepEqual([f.error.textContent, f.form.went], ['Write at least one asset that is in scope.', 'in_scope']);
  f.form.elements.in_scope.value = '*.example.com\nexample.com\n';
  await f.send();
  assert.equal(f.error.textContent, 'AutoAR has this program already: <b>Acme</b>.');
  assert.ok(!f.layer.removed, 'what was typed stays');
  refuse = false;
  await f.send();
  assert.ok(f.layer.removed);
  assert.deepEqual(JSON.parse(p.calls.filter((c) => c.startsWith('POST /api/programs/own')).at(-1).split('/own ')[1]),
    { name: 'Acme Private', platform: 'Self-hosted', url: 'https://example.com/security', in_scope: '*.example.com\nexample.com', out_of_scope: 'blog.example.com', rules: 'No scanners' });
  assert.match(drawer(p)[0].innerHTML, /tri-dtitle">Acme Private<[\s\S]*href="https:\/\/example\.com\/security"[\s\S]*data-act="edit">Edit</);
  await p.tab('domains');
  assert.equal(p.part('as-main').hidden, true, 'the button belongs to the programs');
});

test('a program of our own is edited and deleted from its drawer, and those of a platform are not', async () => {
  const stored = { handle: 'acme_private', name: `Acme${EVIL}`, platform: 'BI.ZONE', url: 'https://example.com/a', in_scope: `a.example.com${EVIL}`, out_of_scope: '', rules: '</textarea><img src=x>' };
  const mine = { platform: 'manual', handle: 'acme_private', name: 'Acme Private', state: 'imported' };
  const p = await open({ files: ['programs.js', 'own-program.js'], api: { '/api/scope/programs?': answer({ programs: [mine, LISTED[0]] }), '/api/assets?tab=programs': { items: [], total: 0 }, '/api/scope/program-detail?': { assets: [], findings: { count: 0, recent: [] } }, '/api/programs/own/acme_private': stored } });
  p.window.apiPut = async (url, body) => { p.calls.push(`PUT ${url} ${body.name}`); return { ...mine, name: body.name, in_scope: 1, out_of_scope: 0 }; };
  await p.rest();
  await p.row(0);
  assert.match(drawer(p)[0].innerHTML, /Acme</);
  assert.doesNotMatch(drawer(p)[0].innerHTML, /data-act="edit"/);
  await p.row(1);
  const edit = () => drawer(p)[0].querySelector('[data-act="edit"]').on.click();
  const f = await ownForm(p, edit, { name: 'Acme Two', in_scope: 'a.example.com' });
  assert.equal(drawer(p).length, 0);
  assert.match(f.layer.innerHTML, /<h2>Edit program</);
  assert.match(f.box.innerHTML, /<option value="BI\.ZONE" selected>/, 'a platform we have no name for stays');
  assert.doesNotMatch(f.box.innerHTML, /<img/);
  await f.send();
  assert.ok(p.calls.includes('PUT /api/programs/own/acme_private Acme Two'));
  assert.match(drawer(p)[0].innerHTML, /tri-dtitle">Acme Two</);

  const g = await ownForm(p, edit);
  const remove = g.form.querySelector('[data-op-delete]');
  p.confirm = false;
  await remove.on.click();
  assert.match(p.asked.at(-1), /Delete the program[\s\S]*Findings, subdomains and hunts stay\./);
  assert.ok(!p.calls.includes('DELETE /api/programs/own/acme_private'));
  p.confirm = true;
  await remove.on.click();
  assert.ok(p.calls.includes('DELETE /api/programs/own/acme_private'));
  assert.ok(g.layer.removed);
});

test('an external program is shown, and its button opens our own form filled in', async () => {
  const ext = { platform: 'ext', handle: 'acme', name: `Acme${EVIL}`, url: 'https://example.com/security', state: 'public_mode', submission_state: 'open', offers_bounties: true, external_platform: 'Self-hosted', scope_targets: 2, metrics: { currency: 'EUR', bounty_min: 100, bounty_max: 5000 } };
  const saved = { platform: 'manual', handle: 'acme', name: 'Acme', in_scope: 1, out_of_scope: 1 };
  const p = await open({
    me: { role: 'member' }, files: ['programs.js', 'own-program.js'],
    api: {
      '/api/scope/programs?': answer({ programs: [ext, LISTED[0]] }), '/api/assets?tab=programs': { items: [], total: 0 },
      '/api/scope/program-detail?': { assets: ['*.example.com', `Payment APIs${EVIL}`], out_of_scope: ['blog.example.com'], findings: { count: 0, recent: [] } },
      '/api/scope/program-policy?': { url: ext.url, text: 'Not allowed: dos, automated scanning' }, 'POST /api/programs/own': () => saved,
    },
  });
  await p.rest();
  assert.match(p.text('as-platform'), /External \(1\) HackerOne \(1\)/);
  assert.match(p.text(), /EXT Public 2 — — — — €100– €5k/);
  await p.row(0); // the one with a newest asset
  assert.doesNotMatch(drawer(p)[0].innerHTML, /data-act="take"/);
  await p.row(1);
  const f = await ownForm(p, () => drawer(p)[0].on.click({ target: { closest: (q) => (q === '[data-act]' ? { getAttribute: () => 'take' } : null) } }), { name: 'Acme', platform: 'Self-hosted', url: ext.url, in_scope: '*.example.com', out_of_scope: 'blog.example.com', rules: 'Not allowed: dos' });
  assert.equal(drawer(p).length, 0);
  assert.match(f.layer.innerHTML, /<h2>Add program</);
  assert.match(f.box.innerHTML, /Check it on <a href="https:\/\/example\.com\/security"[^>]*>the program's page<\/a>/);
  assert.match(f.box.innerHTML, /\*\.example\.com\nPayment APIs[\s\S]*blog\.example\.com<\/textarea>[\s\S]*Not allowed: dos, automated scanning<\/textarea>/);
  assert.match(f.box.innerHTML, /<option value="Self-hosted" selected>/);
  assert.doesNotMatch(f.box.innerHTML, /<img|data-op-delete/);
  await f.send();
  assert.ok(p.calls.some((c) => c.startsWith('POST /api/programs/own')));
  assert.match(drawer(p)[0].innerHTML, /tri-dtitle">Acme</);
});
