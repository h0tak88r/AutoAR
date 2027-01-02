const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

// Scan titles/descriptions come from operators AND from the MCP agent (which
// may echo target content), so every place that renders them must escape.
function load() {
  const context = {
    console, Date, Math, Number, String, JSON, Set, Object, Array,
    document: { getElementById: () => null, addEventListener() {} },
    window: {},
  };
  context.window = {
    state: { scans: { active_scans: [], recent_scans: [] }, scanListUI: {}, error: {} },
    esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    scanTypeLabel: (t) => ({ nuclei: 'Nuclei', domain_run: 'Full Domain' }[t] || t),
    fmtDate: () => 'date',
    statusBadge: (st) => `<span class="badge">${st}</span>`,
    addEventListener() {},
  };
  vm.createContext(context);
  for (const rel of ['internal/api/ui/pages/scan-meta.js', 'internal/api/ui/pages/scans-page.js']) {
    vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  }
  return context.window;
}

const EVIL = '<img src=x onerror=alert(1)>';

test('title falls back to "<Type> · <target>" and names the global target', () => {
  const w = load();
  assert.equal(w.scanTitle({ scan_type: 'nuclei', target: 'global-subdomains' }), 'Nuclei · all subdomains');
  assert.equal(w.scanTitle({ scan_type: 'domain_run', target: 'example.com' }), 'Full Domain · example.com');
  assert.equal(w.scanTitle({ scan_type: 'nuclei', target: 'global-subdomains', name: '  Smarty sweep ' }), 'Smarty sweep');
  assert.equal(w.scanDescription({ description: ' why \n' }), 'why');
});

test('a docker scan over all programs says so and counts domains', () => {
  const w = load();
  const s = { scan_id: 's1', scan_type: 'docker-exposure', target: 'all-programs', status: 'running', command: 'inprocess:docker-exposure target=all-programs sweep=true', can_pause: true, hosts_done: 50, hosts_total: 200 };
  assert.match(w.scanTitle(s), /all programs$/);
  assert.match(w.scanTitle({ ...s, target: 'all-programs-h1' }), /all programs on HackerOne$/);
  assert.match(w.ScansPage.scanItemHtml(s), /50 of 200 domains done \(25%\)/);
  assert.match(w.ScansPage.scanItemHtml({ ...s, scan_type: 'nuclei', target: 'global-subdomains' }), /50 of 200 hosts done/);
  const wizard = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages/launch-wizard.js'), 'utf8');
  assert.match(wizard, /if \(chk\('wiz-docker-all'\)\) \{[^}]*payload = \{ all: true, platform: val\('wiz-docker-platform'\) \|\| undefined \};/);
});

test('active scan card shows title, target and description as inert text', () => {
  const w = load();
  const html = w.ScansPage.scanItemHtml({
    scan_id: 's1', scan_type: 'nuclei', target: EVIL, status: 'running', name: EVIL, description: EVIL,
    started_at: new Date().toISOString(), created_by: EVIL,
  });
  assert.doesNotMatch(html, /<img/i);
  assert.ok(html.includes('class="scan-title">&lt;img'), 'title rendered escaped');
  assert.ok(html.includes('class="scan-desc"'), 'description shown');
  assert.ok(html.includes('data-scan-action="edit"'), 'running scans can be renamed from the card');
});

test('auto-titled card drops the duplicate type chip; custom titles keep it', () => {
  const w = load();
  const auto = w.ScansPage.scanItemHtml({ scan_id: 's', scan_type: 'nuclei', target: 'global-subdomains', status: 'running' });
  assert.ok(!auto.includes('scan-type-chip'), 'title already says Nuclei');
  const named = w.ScansPage.scanItemHtml({ scan_id: 's', scan_type: 'nuclei', target: 'global-subdomains', status: 'running', name: 'Smarty' });
  assert.ok(named.includes('scan-type-chip'));
});

test('recent scans row shows title over target and escapes everything', () => {
  const w = load();
  const html = w.ScansPage.scanRowHtml({
    scan_id: 's2', scan_type: 'nuclei', target: 'global-subdomains', status: 'completed', name: EVIL, description: EVIL,
    started_at: new Date().toISOString(),
  });
  assert.doesNotMatch(html, /<img/i);
  assert.ok(html.includes('class="scan-row-title">&lt;img'));
  assert.ok(html.includes('class="scan-row-target">global-subdomains'));
});

test('type labels carry no leading space (emoji-strip leftover)', () => {
  const w = load();
  for (const t of ['nuclei', 'domain_run', 'recon', 'ports']) {
    const label = w.ScansPage.scanTypeLabel(t);
    assert.equal(label, label.trim(), `"${label}" for ${t}`);
  }
});

test('private scans: admins get the switch and the badge, members neither', () => {
  const w = load();
  assert.match(w.ScanMeta.launchMetaFields('wiz'), /id="wiz-private"/, 'open/admin mode offers Private');
  assert.match(w.ScansPage.scanItemHtml({ scan_id: 's', scan_type: 'nuclei', target: 't', status: 'running', private: true }), /scan-private-badge/);
  assert.doesNotMatch(w.ScansPage.scanItemHtml({ scan_id: 's', scan_type: 'nuclei', target: 't', status: 'running' }), /scan-private-badge/);
  w.isAdminUser = () => false;
  assert.doesNotMatch(w.ScanMeta.launchMetaFields('wiz'), /private/i, 'members get no switch');
  assert.equal(w.ScanMeta.readLaunchMeta('wiz').private, false);
});

test('applyLaunchMeta sends private and says so loudly when it fails', async () => {
  const w = load();
  const sent = [];
  const toasts = [];
  w.showToast = (type, title) => toasts.push([type, title]);
  w.apiPatch = async (url, body) => { sent.push(body); };
  await w.applyLaunchMeta('s1', { name: '', description: '', private: true });
  assert.equal(JSON.stringify(sent), JSON.stringify([{ private: true }]));
  w.apiPatch = async () => { throw new Error('boom'); };
  await w.applyLaunchMeta('s1', { private: true });
  assert.deepEqual(toasts, [['error', 'Scan is NOT private']]);
});

test('Pause is offered only where the scan can go on from a point, and can be taken back', () => {
  const w = load();
  const actions = (s) => [...w.ScansPage.scanItemHtml({ scan_id: 's1', scan_type: 'nuclei', target: 'global-subdomains', ...s }).matchAll(/data-scan-action="(run-first|pause|resume-paused|cancel)"[^>]*>\s*([^<]*)</g)].map((m) => `${m[1]}: ${m[2]}`);
  assert.deepEqual(actions({ status: 'running' }), ['cancel: Stop'], 'no point to go on from');
  assert.deepEqual(actions({ status: 'running', can_pause: true }), ['pause: Pause', 'cancel: Stop']);
  assert.deepEqual(actions({ status: 'running', pause_requested: true }), ['resume-paused: Keep running', 'cancel: Stop']);
  assert.deepEqual(actions({ status: 'paused' }), ['resume-paused: Resume', 'cancel: Stop']);
  assert.deepEqual(actions({ status: 'queued' }), ['run-first: Run first', 'cancel: Stop']);
  const badge = (s) => w.ScansPage.scanItemHtml({ scan_id: 's1', scan_type: 'nuclei', target: 'x', ...s }).match(/class="badge[^>]*>\s*([^<]*)</)[1];
  assert.deepEqual([badge({ status: 'running', can_pause: true }), badge({ status: 'running', pause_requested: true }), badge({ status: 'paused' })], ['* live', 'pausing…', 'paused']);
});

test('a full scan shows its hosts, or that it waits for its turn, instead of "Starting up"', () => {
  const card = (s) => load().ScansPage.scanItemHtml({ scan_id: 's', scan_type: 'nuclei', target: 'global-subdomains', status: 'running', ...s });
  const runs = card({ hosts_done: 575000, hosts_total: 638742 });
  assert.match(runs, /575,000 of 638,742 hosts done \(90%\)/);
  assert.match(runs, /\* live/);
  assert.doesNotMatch(runs, /Starting up|Waiting/);
  const waits = card({ hosts_done: 300000, hosts_total: 638742, waits_for_turn: true });
  assert.match(waits, /Waiting for its turn · 300,000 of 638,742 hosts done \(46%\)/);
  assert.match(waits, />waiting</);
  assert.doesNotMatch(waits, /\* live/);
  assert.match(card({ waits_for_turn: true }), />Waiting for its turn</);
  assert.match(card({}), /Starting up/);
  // Odd numbers never show more than all, or code.
  assert.match(card({ hosts_done: 12, hosts_total: 10 }), /10 of 10 hosts done \(100%\)/);
  assert.doesNotMatch(card({ hosts_done: EVIL, hosts_total: EVIL }), /<img|NaN/);
});

test('a scan that waits can be put first, and then says that it runs next', () => {
  const card = (s) => load().ScansPage.scanItemHtml({ scan_id: 's1', scan_type: 'nuclei', target: 'global-subdomains', ...s });
  const button = /data-scan-action="run-first" data-scan-id="s1"/;
  for (const s of [{ status: 'queued' }, { status: 'running', waits_for_turn: true }]) {
    assert.match(card(s), button);
    const first = card({ ...s, run_first: true });
    assert.doesNotMatch(first, button);
    assert.match(first, />runs next</);
  }
  assert.match(card({ status: 'running', waits_for_turn: true, run_first: true, hosts_done: 5, hosts_total: 10 }), /Runs next, when a running full scan is done with its batch · 5 of 10 hosts done/);
  for (const s of [{ status: 'running' }, { status: 'running', run_first: true }, { status: 'paused' }]) assert.doesNotMatch(card(s), /run-first|runs next/i);
});

test('the launch form puts a scan first right after it started, before its title', async () => {
  const sent = [];
  const w = load();
  w.apiPost = async (u) => { sent.push(['POST', u]); return {}; };
  w.apiPatch = async (u, b) => { sent.push(['PATCH', u, JSON.stringify(b)]); return {}; };
  assert.match(w.ScanMeta.launchMetaFields('wiz'), /id="wiz-first"/);
  await w.ScanMeta.applyLaunchMeta('s 1', { name: 'Acme', runFirst: true });
  await w.ScanMeta.applyLaunchMeta('s2', { name: '', runFirst: false });
  assert.deepEqual(sent, [['POST', '/api/scans/s%201/run-first'], ['PATCH', '/api/scans/s%201', '{"name":"Acme"}']]);
});
