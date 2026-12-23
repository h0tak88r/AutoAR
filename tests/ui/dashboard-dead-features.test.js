// Dashboard controls that looked present but did nothing, or always failed:
// Browse R2 on GitHub scans threw, members saw delete/R2/edit buttons the
// server refuses, a cancelled scan-detail Delete left the page anyway, a
// refused API key was reported as saved, and the scan wizard sent options the
// handlers do not take.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const pages = path.join(repoRoot, 'internal/api/ui/pages');
const read = (rel) => fs.readFileSync(path.join(pages, rel), 'utf8');
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function run(context, files) {
  vm.createContext(context);
  for (const rel of files) vm.runInContext(read(rel), context, { filename: rel });
  return context.window;
}

test('Browse R2 prefixes for GitHub scans use the scan id and never throw without one', () => {
  const w = run({ console, URL, Set, String, window: {} }, ['r2-prefixes.js']);
  const { r2PrefixesForScan } = w.R2PrefixesPage;
  const gh = Array.from(r2PrefixesForScan('octo/repo', 'github', 'scan-42'));
  assert.equal(gh[0], 'new-results/scan-42/');
  assert.ok(gh.includes('new-results/github/repos/octo/repo/'));
  const org = Array.from(r2PrefixesForScan('octo', 'github_org', ''));
  assert.deepEqual(org, ['new-results/github/orgs/octo/', 'github/orgs/octo/']);
  assert.ok(!org.some((p) => p.includes('undefined')));
});

function loadScansPage(role, username) {
  return run({
    console, Date, Math, Number, String, JSON, Set, Object, Array,
    document: { getElementById: () => null, addEventListener() {} },
    window: {
      state: { _me: role ? { role, username: username || '' } : undefined, scans: { active_scans: [], recent_scans: [] }, scanListUI: {}, error: {} },
      esc,
      scanTypeLabel: (t) => t,
      fmtDate: () => 'date',
      statusBadge: (st) => `<span class="badge">${st}</span>`,
      addEventListener() {},
    },
  }, ['dashboard-bootstrap.js', 'scan-meta.js', 'scans-page.js']);
}

test('a discovered asset says whether it is live', async () => {
  const box = {};
  const window = { esc, apiFetch: async () => ({ assets: [{ subdomain: 'a.example.com', is_live: true }, { subdomain: 'b.example.com', is_live: false }] }) };
  const w = run({ console, Date, Math, String, window, document: { getElementById: () => box, addEventListener() {} } }, ['scans-page.js']);
  await w.loadDiscoveredAssets();
  assert.deepEqual(Array.from(box.innerHTML.matchAll(/>(Yes|No)</g), (m) => m[1]), ['Yes', 'No']);
});

test('a discovered asset says when a hunt found it, and nothing else about its source', async () => {
  const box = {};
  const created_at = Date.now() / 1000 - 7200;
  const window = { esc, apiFetch: async () => ({ assets: [{ subdomain: 'a.example.com', created_at, source: 'hunt' }, { subdomain: 'b.example.com', created_at, source: '<img src=x>' }] }) };
  const w = run({ console, Date, Math, String, window, document: { getElementById: () => box, addEventListener() {} } }, ['scans-page.js']);
  await w.loadDiscoveredAssets();
  assert.deepEqual(Array.from(box.innerHTML.matchAll(/>(2h ago[^<]*)</g), (m) => m[1]), ['2h ago, by a hunt', '2h ago']);
  assert.doesNotMatch(box.innerHTML, /<img/);
});

test('members see and control every shared scan like the admin', () => {
  const done = { scan_id: 's1', scan_type: 'github', target: 'octo/repo', status: 'completed', started_at: new Date().toISOString(), created_by: 'alice' };
  const running = { ...done, scan_id: 's2', status: 'running' };
  const othersDone = { ...done, scan_id: 's3', created_by: 'bob' };
  const othersRunning = { ...running, scan_id: 's4', created_by: 'bob' };
  const systemDone = { ...done, scan_id: 's5', created_by: '' };

  const admin = loadScansPage('admin', 'root');
  for (const s of [done, othersDone, systemDone]) {
    const row = admin.ScansPage.scanRowHtml(s);
    assert.match(row, /data-scan-action="delete"/);
    assert.match(row, /class="scan-row-select"/, 'bulk selection');
  }
  assert.match(admin.ScansPage.scanRowHtml(done), /data-scan-action="browse-r2" data-scan-id="s1"/, 'Browse R2 carries the scan id');
  assert.match(admin.ScansPage.scanItemHtml(othersRunning), /data-scan-action="edit"/);
  assert.match(admin.ScansPage.scanItemHtml(othersRunning), /data-scan-action="cancel"/);

  const member = loadScansPage('member', 'alice');
  const own = member.ScansPage.scanRowHtml(done);
  assert.match(own, /data-scan-action="delete"/, 'a member deletes their own scan');
  assert.match(own, /data-scan-action="rescan"/, 'members rescan their own scans');
  assert.match(own, /browse-r2/, 'members browse R2');
  assert.match(own, /class="scan-row-select"/, 'members bulk-select too');
  assert.match(member.ScansPage.scanItemHtml(running), /data-scan-action="cancel"/);
  assert.match(member.ScansPage.scanItemHtml(running), /data-scan-action="edit"/);
  for (const s of [othersDone, systemDone]) {
    const row = member.ScansPage.scanRowHtml(s);
    assert.match(row, /data-scan-action="delete"/);
    assert.match(row, /data-scan-action="rescan"/);
    assert.match(row, /browse-r2/);
    assert.match(row, /data-scan-action="open"/, 'every shared scan opens');
  }
  const theirs = member.ScansPage.scanItemHtml(othersRunning);
  assert.match(theirs, /data-scan-action="cancel"/);
  assert.match(theirs, /data-scan-action="edit"/);
  assert.match(theirs, /data-scan-action="open"/);
});

function loadScanActions(opts) {
  const calls = { deleted: [], toasts: [] };
  const w = run({
    console, Promise, JSON, Number, String, Array,
    setTimeout: () => 0, clearTimeout() {},
    document: { getElementById: () => null, querySelectorAll: () => [] },
    window: {
      state: { scans: { recent_scans: [] } },
      uiConfirm: async () => opts.confirm,
      apiDelete: async (p) => { calls.deleted.push(p); if (opts.fail) throw new Error('read-only'); return {}; },
      showToast: (...t) => calls.toasts.push(t),
      loadScans() {}, loadStats() {},
    },
  }, ['scan-actions.js']);
  return { page: w.ScanActionsPage, calls };
}

test('deleteScan says whether the scan is gone, so scan detail only leaves on success', async () => {
  assert.equal(await loadScanActions({ confirm: false }).page.deleteScan('s1'), false);
  const failed = loadScanActions({ confirm: true, fail: true });
  assert.equal(await failed.page.deleteScan('s1'), false);
  assert.equal(failed.calls.toasts[0][1], 'Delete failed');
  assert.equal(await loadScanActions({ confirm: true }).page.deleteScan('s1'), true);
  assert.match(read('scan-detail.js'), /if \(await window\.deleteScan\(scanId, target\)\) navigateTo\('overview'\)/);
});

test('a settings save the server refused (warnings) is reported as an error, not "Saved!"', async () => {
  const source = read('settings.js');
  const toasts = [];
  const input = { value: 'tok-one' };
  const window = {
    state: {},
    showToast: (kind, title, msg) => toasts.push({ kind, title, msg }),
    buildAuthHeaders: async (h) => h,
    apiFetch: async () => ({}),
  };
  const ctx = {
    window, console, setTimeout, clearTimeout,
    document: { getElementById: (id) => (id === 'bc-token-input' ? input : null), querySelectorAll: () => [] },
    fetch: async () => ({ ok: true, json: async () => ({ ok: true, warnings: ['BUGCROWD_TOKEN not saved: value looks like two tokens pasted together'] }) }),
  };
  vm.runInNewContext(source, ctx);
  await window.SettingsPage.saveBugcrowdToken();
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].kind, 'error');
  assert.match(toasts[0].msg, /BUGCROWD_TOKEN not saved/);

  toasts.length = 0;
  ctx.fetch = async () => ({ ok: false, json: async () => ({ error: 'webhook URL must use https' }) });
  await window.SettingsPage.saveBugcrowdToken();
  assert.match(toasts[0].msg, /webhook URL must use https/, 'the server reason is shown');
});

test('scan wizard: ASR modes are the ones scanASR accepts, and DNS sends its type', () => {
  const src = read('launch-wizard.js');
  const asr = src.match(/asr: \(\) => domainForm\(\) \+ select\('wiz-mode', (\[.*?\]\]), /);
  assert.ok(asr, 'ASR form found');
  const modes = JSON.parse(asr[1].replace(/'/g, '"')).map((o) => o[0]);
  assert.deepEqual(modes, ['5', '4', '3', '2', '1']);
  assert.match(src, /endpoint = '\/scan\/asr';\n payload = \{ domain, mode: val\('wiz-mode'\) \|\| '5' \};/);
  assert.match(src, /select\('wiz-dns-type', \[\['takeover', 'Takeover'\], \['dangling-ip', 'Dangling IP'\]\]/);
  assert.match(src, /payload = \{ domain, dns_type: val\('wiz-dns-type'\) \|\| 'takeover' \};/);
});
